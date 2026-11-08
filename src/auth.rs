use std::{
    io,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use actix_web::{
    Error, HttpMessage, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    http::header,
    middleware::Next,
    web,
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm, PublicKeyUse},
};
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::config::AuthConfig;

const KEY_TTL: Duration = Duration::from_secs(3600);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_JWKS_BYTES: usize = 64 * 1024;

pub struct AuthState(pub Option<Verifier>);

pub struct VerifiedIdentity {
    pub subject: String,
}

#[derive(Debug, PartialEq)]
enum AuthError {
    Invalid,
    Forbidden,
    Unavailable,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    client_id: String,
    token_use: String,
    iat: u64,
    exp: u64,
    #[serde(rename = "cognito:groups", default)]
    groups: Vec<String>,
}

struct KeyCache {
    keys: JwkSet,
    fetched_at: Option<Instant>,
    attempted_at: Option<Instant>,
    refresh_failed: bool,
}

pub struct Verifier {
    config: AuthConfig,
    http: reqwest::Client,
    jwks_url: String,
    cache: Mutex<KeyCache>,
    pub(crate) userinfo_url: Option<String>,
}

impl Verifier {
    pub fn new(config: AuthConfig) -> io::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .connect_timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(io::Error::other)?;
        let jwks_url = format!("{}/.well-known/jwks.json", config.issuer);
        Ok(Self {
            config,
            http,
            jwks_url,
            userinfo_url: None,
            cache: Mutex::new(KeyCache {
                keys: JwkSet { keys: vec![] },
                fetched_at: None,
                attempted_at: None,
                refresh_failed: false,
            }),
        })
    }

    async fn profile(&self, token: &str, subject: &str) -> Result<crate::users::UserProfile, ()> {
        let url = self.userinfo_url.as_ref().ok_or(())?;
        let mut response = self.http.get(url).bearer_auth(token).send().await.map_err(|_| ())?;
        if !response.status().is_success() { return Err(()); }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if body.len() + chunk.len() > 16 * 1024 { return Err(()); }
            body.extend_from_slice(&chunk);
        }
        let profile: crate::users::UserProfile = serde_json::from_slice(&body).map_err(|_| ())?;
        profile.validate(subject)?;
        Ok(profile)
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        let fresh = cache
            .fetched_at
            .is_some_and(|at| now.duration_since(at) < KEY_TTL);
        let cached = cache.keys.find(kid);
        if fresh && cached.is_some() {
            return Self::decoding_key(&cache.keys, kid);
        }
        if cache
            .attempted_at
            .is_some_and(|at| now.duration_since(at) < REFRESH_COOLDOWN)
        {
            return Err(if cache.refresh_failed || !fresh {
                AuthError::Unavailable
            } else {
                AuthError::Invalid
            });
        }
        cache.attempted_at = Some(now);
        match self.fetch_keys().await {
            Ok(keys) => {
                cache.keys = keys;
                cache.fetched_at = Some(Instant::now());
                cache.refresh_failed = false;
                Self::decoding_key(&cache.keys, kid)
            }
            Err(()) => {
                cache.refresh_failed = true;
                log::warn!("Cognito signing-key refresh failed");
                Err(AuthError::Unavailable)
            }
        }
    }

    fn decoding_key(keys: &JwkSet, kid: &str) -> Result<DecodingKey, AuthError> {
        let key = keys.find(kid).ok_or(AuthError::Invalid)?;
        if !matches!(key.algorithm, AlgorithmParameters::RSA(_))
            || key.common.key_algorithm != Some(KeyAlgorithm::RS256)
            || key.common.public_key_use != Some(PublicKeyUse::Signature)
        {
            return Err(AuthError::Invalid);
        }
        DecodingKey::from_jwk(key).map_err(|_| AuthError::Invalid)
    }

    async fn fetch_keys(&self) -> Result<JwkSet, ()> {
        let mut response = self.http.get(&self.jwks_url).send().await.map_err(|_| ())?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|length| length > MAX_JWKS_BYTES as u64)
        {
            return Err(());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
            if body.len() + chunk.len() > MAX_JWKS_BYTES {
                return Err(());
            }
            body.extend_from_slice(&chunk);
        }
        let keys: JwkSet = serde_json::from_slice(&body).map_err(|_| ())?;
        if keys.keys.is_empty() {
            return Err(());
        }
        Ok(keys)
    }

    async fn verify(&self, token: &str) -> Result<VerifiedIdentity, AuthError> {
        if token.len() > 16 * 1024 {
            return Err(AuthError::Invalid);
        }
        let header = decode_header(token).map_err(|_| AuthError::Invalid)?;
        if header.alg != Algorithm::RS256
            || header.crit.is_some()
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
        {
            return Err(AuthError::Invalid);
        }
        let kid = header
            .kid
            .filter(|kid| !kid.is_empty() && kid.len() <= 256)
            .ok_or(AuthError::Invalid)?;
        let key = self.key(&kid).await?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "iat"]);
        validation.validate_nbf = true;
        validation.leeway = 30;
        let claims = decode::<Claims>(token, &key, &validation)
            .map_err(|_| AuthError::Invalid)?
            .claims;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthError::Unavailable)?
            .as_secs();
        if claims.token_use != "access"
            || claims.client_id != self.config.client_id
            || claims.sub.is_empty()
            || claims.sub.len() > 128
            || header::HeaderValue::from_str(&claims.sub).is_err()
            || claims.iat > now + 30
            || claims.exp <= claims.iat
        {
            return Err(AuthError::Invalid);
        }
        if !claims.groups.iter().any(|group| group == "User") {
            return Err(AuthError::Forbidden);
        }
        Ok(VerifiedIdentity {
            subject: claims.sub,
        })
    }
}

pub async fn authenticate(
    mut req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<EitherBody<impl MessageBody>>, Error> {
    for name in [
        "x-user-id",
        "x-user-role",
        "x-service-name",
        "x-internal-token",
    ] {
        req.headers_mut().remove(name);
    }
    if req.path() == "/health" {
        return next
            .call(req)
            .await
            .map(ServiceResponse::map_into_left_body);
    }
    let verifier = req
        .app_data::<web::Data<AuthState>>()
        .and_then(|state| state.0.as_ref());
    let result = match verifier {
        None => Err(AuthError::Unavailable),
        Some(verifier) => match bearer_token(req.headers()) {
            Some(token) => verifier.verify(token).await,
            None => Err(AuthError::Invalid),
        },
    };
    match result {
        Ok(identity) => {
            if let Some(store) = req.app_data::<web::Data<crate::users::UserStoreState>>()
                .and_then(|state| state.0.as_ref())
            {
                let issuer = &verifier.expect("verified identity has issuer").config.issuer;
                let verifier = verifier.expect("verified identity has profile provider");
                let profile = match bearer_token(req.headers()) {
                    Some(token) => verifier.profile(token, &identity.subject).await,
                    None => Err(()),
                };
                let saved = match profile {
                    Ok(profile) => store.record(issuer, &identity.subject, &profile).await,
                    Err(()) => Err(()),
                };
                if saved.is_err() {
                    return Ok(req.into_response(HttpResponse::ServiceUnavailable()
                        .insert_header((header::CACHE_CONTROL, "no-store"))
                        .json(serde_json::json!({"error": {
                            "code": "user_store_unavailable", "message": "User registry unavailable"
                        }})))
                        .map_into_right_body());
                }
            }
            req.headers_mut().insert(
                header::HeaderName::from_static("x-user-id"),
                header::HeaderValue::from_str(&identity.subject).expect("validated subject"),
            );
            req.headers_mut().insert(
                header::HeaderName::from_static("x-user-role"),
                header::HeaderValue::from_static("cadastrista"),
            );
            req.extensions_mut().insert(identity);
            next.call(req)
                .await
                .map(ServiceResponse::map_into_left_body)
        }
        Err(error) => {
            let (status, code, message) = match error {
                AuthError::Invalid => (401, "invalid_token", "Authentication required"),
                AuthError::Forbidden => (403, "forbidden", "User access required"),
                AuthError::Unavailable => (
                    503,
                    "authentication_unavailable",
                    "Authentication unavailable",
                ),
            };
            log::warn!("Gateway rejected request: {code}");
            let mut response =
                HttpResponse::build(actix_web::http::StatusCode::from_u16(status).unwrap());
            if status == 401 {
                response.insert_header((header::WWW_AUTHENTICATE, "Bearer"));
            }
            Ok(req
                .into_response(
                    response.json(serde_json::json!({"error": {"code": code, "message": message}})),
                )
                .map_into_right_body())
        }
    }
}

fn bearer_token(headers: &header::HeaderMap) -> Option<&str> {
    if headers.get_all(header::AUTHORIZATION).count() != 1 {
        return None;
    }
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.bytes().any(|c| c.is_ascii_whitespace() || c == b',')
    {
        return None;
    }
    Some(token)
}

#[cfg(test)]
mod tests;
