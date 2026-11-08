use std::{io, time::Duration};

use actix_web::{HttpMessage, HttpRequest, HttpResponse, http::StatusCode, web};

use crate::{auth::VerifiedIdentity, config::optional_env};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

pub struct ProxyState(Option<Proxy>);
pub struct SaneamentoState(pub ProxyState);
pub const MAX_SANEAMENTO_BYTES: usize = 64 * 1024 * 1024;

impl SaneamentoState {
    pub fn from_env() -> io::Result<Self> {
        Ok(Self(ProxyState::parse(
            &optional_env("SANEAMENTO_SERVICE_URL")?,
            &optional_env("INTERNAL_SERVICE_TOKEN")?,
        )?))
    }
}

struct Proxy {
    base: reqwest::Url,
    http: reqwest::Client,
}

impl ProxyState {
    pub fn from_env() -> io::Result<Self> {
        Self::parse(
            &optional_env("CADASTRO_SERVICE_URL")?,
            &optional_env("INTERNAL_SERVICE_TOKEN")?,
        )
    }

    pub(crate) fn parse(base: &str, token: &str) -> io::Result<Self> {
        if base.is_empty() {
            return Ok(Self(None));
        }
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "CADASTRO_SERVICE_URL must be an HTTP(S) origin and INTERNAL_SERVICE_TOKEN must be set",
            )
        };
        let base = reqwest::Url::parse(base).map_err(|_| invalid())?;
        if !matches!(base.scheme(), "http" | "https")
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || base.path() != "/"
            || token.is_empty()
        {
            return Err(invalid());
        }
        let mut internal_token =
            reqwest::header::HeaderValue::from_str(token).map_err(|_| invalid())?;
        internal_token.set_sensitive(true);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-internal-token", internal_token);
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(3))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(io::Error::other)?;
        Ok(Self(Some(Proxy { base, http })))
    }
}

pub async fn forward(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<ProxyState>,
) -> HttpResponse {
    forward_to(req, body, &state, false).await
}

pub async fn forward_saneamento(
    req: HttpRequest,
    body: web::Bytes,
    state: web::Data<SaneamentoState>,
) -> HttpResponse {
    forward_to(req, body, &state.0, true).await
}

async fn forward_to(
    req: HttpRequest,
    body: web::Bytes,
    state: &ProxyState,
    saneamento: bool,
) -> HttpResponse {
    let subject = match req.extensions().get::<VerifiedIdentity>() {
        Some(identity) => identity.subject.clone(),
        None => return failure(StatusCode::UNAUTHORIZED, "authentication_required"),
    };
    if req.path() == "/v1/eventos" || req.path().starts_with("/v1/eventos/") {
        return failure(StatusCode::FORBIDDEN, "machine_access_only");
    }
    let Some(proxy) = state.0.as_ref() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "upstream_not_configured");
    };
    let mut url = proxy.base.clone();
    let path = if saneamento {
        match req.path().strip_prefix("/api/saneamento/") {
            Some(tail) if !tail.is_empty() => format!("/api/{tail}"),
            _ => return failure(StatusCode::BAD_REQUEST, "invalid_upstream_path"),
        }
    } else {
        req.uri().path().to_owned()
    };
    url.set_path(&path);
    url.set_query(req.uri().query());
    if !url
        .path()
        .starts_with(if saneamento { "/api/" } else { "/v1/" })
    {
        return failure(StatusCode::BAD_REQUEST, "invalid_upstream_path");
    }
    let method = match reqwest::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(method) => method,
        Err(_) => return failure(StatusCode::METHOD_NOT_ALLOWED, "unsupported_method"),
    };
    let mut request = proxy
        .http
        .request(method, url)
        .header("x-user-id", subject)
        .header("x-user-role", "cadastrista")
        .body(body);
    for name in ["content-type", "accept", "idempotency-key", "traceparent"] {
        if let Some(value) = req.headers().get(name) {
            let Ok(value) = value.to_str() else {
                return failure(StatusCode::BAD_REQUEST, "invalid_header");
            };
            request = request.header(name, value);
        }
    }
    match request.send().await {
        Ok(response) => {
            read_response(
                response,
                if saneamento {
                    MAX_SANEAMENTO_BYTES
                } else {
                    MAX_RESPONSE_BYTES
                },
                saneamento,
            )
            .await
        }
        Err(error) => failure(
            if error.is_timeout() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            },
            "upstream_unavailable",
        ),
    }
}

async fn read_response(
    mut response: reqwest::Response,
    limit: usize,
    saneamento: bool,
) -> HttpResponse {
    if saneamento && response.status() == reqwest::StatusCode::TEMPORARY_REDIRECT {
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok());
        if let Some(location) = location {
            if let Ok(url) = reqwest::Url::parse(location) {
                if url.scheme() == "https"
                    && url
                        .host_str()
                        .is_some_and(|h| h.ends_with(".amazonaws.com"))
                    && url.username().is_empty()
                    && url.password().is_none()
                {
                    return HttpResponse::TemporaryRedirect()
                        .insert_header(("location", location))
                        .insert_header(("cache-control", "no-store"))
                        .finish();
                }
            }
        }
    }
    if response.status().is_redirection()
        || response
            .content_length()
            .is_some_and(|size| size > limit as u64)
    {
        return failure(StatusCode::BAD_GATEWAY, "invalid_upstream_response");
    }
    let status = StatusCode::from_u16(response.status().as_u16()).expect("valid HTTP status");
    let mut outgoing = HttpResponse::build(status);
    outgoing.insert_header(("cache-control", "no-store"));
    for name in ["content-type", "content-disposition"] {
        if let Some(value) = response.headers().get(name).and_then(|v| v.to_str().ok()) {
            outgoing.insert_header((name, value));
        }
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() <= limit => body.extend_from_slice(&chunk),
            Ok(None) => return outgoing.body(body),
            Ok(Some(_)) => return failure(StatusCode::BAD_GATEWAY, "upstream_response_too_large"),
            Err(error) => {
                return failure(
                    if error.is_timeout() {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::BAD_GATEWAY
                    },
                    "upstream_unavailable",
                );
            }
        }
    }
}

fn failure(status: StatusCode, code: &str) -> HttpResponse {
    log::warn!("Gateway forwarding failed: {code}");
    HttpResponse::build(status)
        .json(serde_json::json!({"error": {"code": code, "message": "Request unavailable"}}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, HttpServer, test as actix_test};
    use std::{net::TcpListener, sync::Mutex};

    #[test]
    fn forwarding_requires_both_settings_and_an_origin() {
        assert!(ProxyState::parse("", "").unwrap().0.is_none());
        assert!(ProxyState::parse("", "shared-token").unwrap().0.is_none());
        assert!(ProxyState::parse("http://cadastro:8000", "test-only-token").is_ok());
        for (base, token) in [
            ("http://cadastro:8000", ""),
            ("http://user:password@cadastro:8000", "token"),
            ("http://cadastro:8000/path", "token"),
            ("http://cadastro:8000/?secret=x", "token"),
            ("file:///tmp/data", "token"),
        ] {
            assert!(ProxyState::parse(base, token).is_err());
        }
    }

    #[actix_web::test]
    async fn forwarding_failures_are_bounded_and_do_not_leak_upstream_details() {
        let response = web::Data::new(Mutex::new((302_u16, "redirect".to_owned())));
        let data = response.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = HttpServer::new(move || {
            App::new().app_data(data.clone()).default_service(web::to(
                |state: web::Data<Mutex<(u16, String)>>| async move {
                    let (status, body) = state.lock().unwrap().clone();
                    HttpResponse::build(StatusCode::from_u16(status).unwrap())
                        .insert_header(("location", "http://example.invalid/never-follow"))
                        .body(body)
                },
            ))
        })
        .workers(1)
        .disable_signals()
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let state =
            web::Data::new(ProxyState::parse(&format!("http://{address}"), "test-token").unwrap());
        let request = || {
            let req = actix_test::TestRequest::get()
                .uri("/v1/propostas")
                .to_http_request();
            req.extensions_mut().insert(VerifiedIdentity {
                subject: "test-user".to_owned(),
            });
            req
        };
        assert_eq!(
            forward(request(), web::Bytes::new(), state.clone())
                .await
                .status(),
            StatusCode::BAD_GATEWAY
        );
        *response.lock().unwrap() = (200, "x".repeat(MAX_RESPONSE_BYTES + 1));
        assert_eq!(
            forward(request(), web::Bytes::new(), state.clone())
                .await
                .status(),
            StatusCode::BAD_GATEWAY
        );
        let absent = web::Data::new(ProxyState(None));
        assert_eq!(
            forward(request(), web::Bytes::new(), absent).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let unsigned = actix_test::TestRequest::get()
            .uri("/v1/propostas")
            .to_http_request();
        assert_eq!(
            forward(unsigned, web::Bytes::new(), state.clone())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        handle.stop(false).await;
        let failed = forward(request(), web::Bytes::new(), state).await;
        assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
        let body = actix_web::body::to_bytes(failed.into_body()).await.unwrap();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(!text.contains("127.0.0.1") && !text.contains("test-token"));
    }
}
