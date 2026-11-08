use std::{
    net::TcpListener,
    sync::{Arc, Mutex as StdMutex, OnceLock},
};

use actix_web::{
    App, HttpRequest, HttpServer, dev::ServerHandle, http::StatusCode, middleware::from_fn, test,
};
use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{EncodingKey, Header, encode, jwk::Jwk};
use serde_json::{Value, json};

use super::*;

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_test";

#[actix_web::test]
async fn saneamento_is_authenticated_and_forwards_only_trusted_identity() {
    let (verifier, _, keys_handle) = keys_server().await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = HttpServer::new(|| {
        App::new().default_service(web::to(|request: HttpRequest| async move {
            HttpResponse::Ok().json(json!({"path":request.path(),
            "user":request.headers().get("x-user-id").unwrap().to_str().unwrap(),
            "role":request.headers().get("x-user-role").unwrap().to_str().unwrap(),
            "internal":request.headers().get("x-internal-token").unwrap().to_str().unwrap(),
            "bearer":request.headers().contains_key("authorization")}))
        }))
    })
    .workers(1)
    .disable_signals()
    .listen(listener)
    .unwrap()
    .run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(AuthState(Some(verifier))))
            .app_data(web::Data::new(crate::proxy::SaneamentoState(
                crate::proxy::ProxyState::parse(&format!("http://{address}"), "test-internal")
                    .unwrap(),
            )))
            .wrap(from_fn(authenticate))
            .route(
                "/api/saneamento/{tail:.*}",
                web::to(crate::proxy::forward_saneamento),
            ),
    )
    .await;
    let anonymous = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/saneamento/saude")
            .to_request(),
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let signed = token(&claims(), "key1");
    let response = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/saneamento/saude")
            .insert_header(("authorization", format!("Bearer {signed}")))
            .insert_header(("x-user-id", "spoofed"))
            .insert_header(("x-internal-token", "spoofed"))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = test::read_body_json(response).await;
    assert_eq!(
        body,
        json!({"path":"/api/saude","user":"verified-user","role":"cadastrista","internal":"test-internal","bearer":false})
    );
    handle.stop(true).await;
    keys_handle.stop(true).await;
}

fn signing_key() -> &'static KeyPair {
    static KEY: OnceLock<KeyPair> = OnceLock::new();
    KEY.get_or_init(|| KeyPair::generate(KeySize::Rsa2048).unwrap())
}

fn jwks(kid: &str) -> String {
    let public = DecodingKey::from_rsa_der(signing_key().public_key().as_ref());
    let mut jwk = Jwk::from_decoding_key(&public, Some(Algorithm::RS256)).unwrap();
    jwk.common.key_id = Some(kid.to_owned());
    jwk.common.public_key_use = Some(PublicKeyUse::Signature);
    serde_json::to_string(&JwkSet { keys: vec![jwk] }).unwrap()
}

fn claims() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"sub": "verified-user", "iss": ISSUER, "client_id": "client123", "token_use": "access",
        "iat": now, "exp": now + 900, "cognito:groups": ["User"]})
}

fn token(claims: &Value, kid: &str) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    signed_token(&header, claims)
}

fn signed_token(header: &Header, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    );
    let mut signature = vec![0; signing_key().public_modulus_len()];
    signing_key()
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            input.as_bytes(),
            &mut signature,
        )
        .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

struct Mock {
    body: String,
    status: u16,
    calls: usize,
    delay: Duration,
}

async fn keys_server() -> (Verifier, Arc<StdMutex<Mock>>, ServerHandle) {
    let state = Arc::new(StdMutex::new(Mock {
        body: jwks("key1"),
        status: 200,
        calls: 0,
        delay: Duration::ZERO,
    }));
    let data = web::Data::new(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        App::new().app_data(data.clone())
        .route("/test-tokens", web::get().to(|query: web::Query<std::collections::HashMap<String, String>>| async move {
            let nonce = query.get("nonce").cloned().unwrap_or_default();
            if nonce.len() > 128 { return HttpResponse::BadRequest().finish(); }
            let access = claims();
            let mut id = access.clone();
            id["token_use"] = json!("id"); id["aud"] = json!("client123"); id["nonce"] = json!(nonce);
            HttpResponse::Ok().json(json!({"token_type":"Bearer", "access_token":token(&access,"key1"),
                "id_token":token(&id,"key1"), "refresh_token":"disposable-test-refresh", "expires_in":900}))
        }))
        .route(
            "/keys",
            web::get().to(|data: web::Data<Arc<StdMutex<Mock>>>| async move {
                let (status, body, delay) = {
                    let mut data = data.lock().unwrap();
                    data.calls += 1;
                    (data.status, data.body.clone(), data.delay)
                };
                actix_web::rt::time::sleep(delay).await;
                HttpResponse::build(StatusCode::from_u16(status).unwrap()).body(body)
            }),
        )
    })
    .workers(1)
    .disable_signals()
    .listen(listener)
    .unwrap()
    .run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    let mut verifier = Verifier::new(AuthConfig {
        issuer: ISSUER.to_owned(),
        client_id: "client123".to_owned(),
    })
    .unwrap();
    verifier.jwks_url = format!("http://{address}/keys");
    (verifier, state, handle)
}

/// Explicit test-only server for real browser -> auth -> proxy -> Cadastro integration.
/// Never compiled into the release binary; no production issuer/identity bypass is introduced.
#[actix_web::test]
#[ignore = "long-running local browser integration fixture, requires GATEWAY_E2E_DIR/UPSTREAM"]
async fn browser_integration_gateway() {
    let directory = std::path::PathBuf::from(
        std::env::var("GATEWAY_E2E_DIR").expect("fixture output directory"),
    );
    let upstream = std::env::var("GATEWAY_E2E_UPSTREAM").expect("disposable Cadastro HTTP origin");
    let url = reqwest::Url::parse(&upstream).unwrap();
    assert_eq!(url.scheme(), "http");
    assert!(matches!(
        url.host_str(),
        Some("127.0.0.1") | Some("localhost")
    ));
    let port: u16 = std::env::var("GATEWAY_E2E_PORT")
        .unwrap_or_else(|_| "18089".to_owned())
        .parse()
        .unwrap();
    let (verifier, _, keys_handle) = keys_server().await;
    let browser_jwks_url = verifier.jwks_url.clone();
    let auth = web::Data::new(AuthState(Some(verifier)));
    let proxy = web::Data::new(
        crate::proxy::ProxyState::parse(&upstream, "browser-integration-internal-token").unwrap(),
    );
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let actual = listener.local_addr().unwrap();
    let server = HttpServer::new(move || {
        App::new()
            .app_data(auth.clone())
            .app_data(proxy.clone())
            .app_data(web::PayloadConfig::new(crate::proxy::MAX_REQUEST_BYTES))
            .wrap(from_fn(authenticate))
            .service(crate::controllers::health::health)
            .route("/v1/{tail:.*}", web::to(crate::proxy::forward))
    })
    .workers(1)
    .disable_signals()
    .listen(listener)
    .unwrap()
    .run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    std::fs::create_dir_all(&directory).unwrap();
    let mut identity = claims();
    identity["exp"] = json!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 7200
    );
    // Ephemeral fixture credentials stay in an ignored test directory, never stdout or source.
    std::fs::write(
        directory.join("gateway.json"),
        serde_json::to_vec(&json!({
            "gateway": format!("http://{actual}"), "token": token(&identity, "key1"),
            "jwks_url": browser_jwks_url,
            "tokens_url": browser_jwks_url.replace("/keys", "/test-tokens"),
            "kind": "cfg(test) gateway with real signature/group checks; not Cognito login"
        }))
        .unwrap(),
    )
    .unwrap();
    while !directory.join("stop").exists() {
        actix_web::rt::time::sleep(Duration::from_millis(200)).await;
    }
    handle.stop(true).await;
    keys_handle.stop(true).await;
}

#[actix_web::test]
async fn verifies_signed_user_and_reuses_cached_keys() {
    let (verifier, state, handle) = keys_server().await;
    for _ in 0..2 {
        assert_eq!(
            verifier
                .verify(&token(&claims(), "key1"))
                .await
                .unwrap()
                .subject,
            "verified-user"
        );
    }
    assert_eq!(state.lock().unwrap().calls, 1);
    handle.stop(true).await;
}

#[actix_web::test]
async fn rejects_invalid_claims_and_removed_human_roles() {
    let (verifier, _, handle) = keys_server().await;
    for (name, value) in [
        ("iss", json!("https://example.invalid")),
        ("client_id", json!("wrong")),
        ("token_use", json!("id")),
        ("sub", json!("")),
        ("exp", json!(1)),
        ("iat", json!(u32::MAX)),
        ("nbf", json!(u32::MAX)),
        ("aud", json!("other-resource")),
    ] {
        let mut payload = claims();
        payload[name] = value;
        assert!(
            matches!(
                verifier.verify(&token(&payload, "key1")).await,
                Err(AuthError::Invalid)
            ),
            "accepted {name}"
        );
    }
    for name in ["sub", "exp", "iat", "iss", "client_id", "token_use"] {
        let mut payload = claims();
        payload.as_object_mut().unwrap().remove(name);
        assert!(
            matches!(
                verifier.verify(&token(&payload, "key1")).await,
                Err(AuthError::Invalid)
            ),
            "missing {name}"
        );
    }
    for groups in [
        json!([]),
        json!(["solicitante"]),
        json!(["cadastrista"]),
        json!(["servico"]),
    ] {
        let mut payload = claims();
        payload["cognito:groups"] = groups;
        assert!(matches!(
            verifier.verify(&token(&payload, "key1")).await,
            Err(AuthError::Forbidden)
        ));
    }
    handle.stop(true).await;
}

#[actix_web::test]
async fn rejects_tampering_algorithms_and_token_controlled_key_sources() {
    let (verifier, state, handle) = keys_server().await;
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("key1".to_owned());
    let forged = encode(
        &header,
        &claims(),
        &EncodingKey::from_secret(b"not-a-cognito-key"),
    )
    .unwrap();
    assert!(matches!(
        verifier.verify(&forged).await,
        Err(AuthError::Invalid)
    ));
    assert_eq!(state.lock().unwrap().calls, 0);
    header.alg = Algorithm::RS256;
    header.jku = Some("https://example.invalid/keys".to_owned());
    let forged = signed_token(&header, &claims());
    assert!(matches!(
        verifier.verify(&forged).await,
        Err(AuthError::Invalid)
    ));
    header.jku = None;
    header.crit = Some(vec!["unsupported".to_owned()]);
    assert!(matches!(
        verifier.verify(&signed_token(&header, &claims())).await,
        Err(AuthError::Invalid)
    ));
    assert_eq!(state.lock().unwrap().calls, 0);
    let signed = token(&claims(), "key1");
    let (prefix, signature) = signed.rsplit_once('.').unwrap();
    let tampered = format!(
        "{prefix}.{}{}",
        if signature.starts_with('A') { "B" } else { "A" },
        &signature[1..]
    );
    assert!(matches!(
        verifier.verify(&tampered).await,
        Err(AuthError::Invalid)
    ));
    handle.stop(true).await;
}

#[actix_web::test]
async fn key_rotation_is_bounded_and_expired_cache_fails_closed() {
    let (verifier, state, handle) = keys_server().await;
    verifier.verify(&token(&claims(), "key1")).await.unwrap();
    state.lock().unwrap().body = jwks("key2");
    assert!(matches!(
        verifier.verify(&token(&claims(), "key2")).await,
        Err(AuthError::Invalid)
    ));
    assert_eq!(state.lock().unwrap().calls, 1);
    verifier.cache.lock().await.attempted_at = Some(Instant::now() - REFRESH_COOLDOWN);
    verifier.verify(&token(&claims(), "key2")).await.unwrap();
    assert_eq!(state.lock().unwrap().calls, 2);
    state.lock().unwrap().status = 503;
    {
        let mut cache = verifier.cache.lock().await;
        cache.fetched_at = Some(Instant::now() - KEY_TTL);
        cache.attempted_at = Some(Instant::now() - REFRESH_COOLDOWN);
    }
    for _ in 0..2 {
        assert!(matches!(
            verifier.verify(&token(&claims(), "key2")).await,
            Err(AuthError::Unavailable)
        ));
    }
    assert_eq!(state.lock().unwrap().calls, 3);
    handle.stop(true).await;
}

#[actix_web::test]
async fn malformed_oversized_and_slow_jwks_are_unavailable() {
    let (verifier, state, handle) = keys_server().await;
    for body in [
        "not-json".to_owned(),
        "{\"keys\":[]}".to_owned(),
        "x".repeat(MAX_JWKS_BYTES + 1),
    ] {
        state.lock().unwrap().body = body;
        verifier.cache.lock().await.attempted_at = None;
        assert!(matches!(
            verifier.verify(&token(&claims(), "key1")).await,
            Err(AuthError::Unavailable)
        ));
    }
    state.lock().unwrap().delay = Duration::from_secs(4);
    verifier.cache.lock().await.attempted_at = None;
    assert!(matches!(
        verifier.verify(&token(&claims(), "key1")).await,
        Err(AuthError::Unavailable)
    ));
    handle.stop(false).await;
}

#[actix_web::test]
async fn middleware_overwrites_identity_and_rejects_spoofing() {
    let (verifier, _, handle) = keys_server().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(AuthState(Some(verifier))))
            .wrap(from_fn(authenticate))
            .route(
                "/protected",
                web::get().to(|req: HttpRequest| async move {
                    assert_eq!(req.headers().get("x-user-role").unwrap(), "cadastrista");
                    assert_eq!(req.headers().get("x-user-id").unwrap(), "verified-user");
                    assert!(req.headers().get("x-internal-token").is_none());
                    assert!(req.headers().get("x-service-name").is_none());
                    assert!(req.extensions().get::<VerifiedIdentity>().is_some());
                    HttpResponse::Ok().finish()
                }),
            ),
    )
    .await;
    let request = || {
        test::TestRequest::get()
            .uri("/protected")
            .insert_header(("x-user-id", "forged-user"))
            .insert_header(("x-user-role", "servico"))
            .insert_header(("x-internal-token", "forged-token"))
            .insert_header(("x-service-name", "worker-service"))
    };
    assert_eq!(
        test::call_service(&app, request().to_request())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let valid = token(&claims(), "key1");
    assert_eq!(
        test::call_service(
            &app,
            request()
                .insert_header(("authorization", format!("Bearer {valid}")))
                .to_request()
        )
        .await
        .status(),
        StatusCode::OK
    );
    let unknown = test::TestRequest::get()
        .uri("/unknown")
        .insert_header(("authorization", format!("Bearer {valid}")))
        .to_request();
    assert_eq!(
        test::call_service(&app, unknown).await.status(),
        StatusCode::NOT_FOUND
    );
    for header in ["", "Basic abc", "Bearer", "Bearer x y", "Bearer x,y"] {
        let response = test::call_service(
            &app,
            request()
                .insert_header(("authorization", header))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get("www-authenticate").unwrap(),
            "Bearer"
        );
    }
    handle.stop(true).await;
}

#[actix_web::test]
async fn health_stays_public_without_configuration_and_other_requests_fail_closed() {
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(AuthState(None)))
            .wrap(from_fn(authenticate))
            .service(crate::controllers::health::health),
    )
    .await;
    let response =
        test::call_service(&app, test::TestRequest::get().uri("/health").to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        test::read_body(response).await.as_ref(),
        br#"{"status":"ok"}"#
    );
    let response =
        test::call_service(&app, test::TestRequest::post().uri("/health").to_request()).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    let response = test::call_service(
        &app,
        test::TestRequest::get().uri("/protected").to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[actix_web::test]
async fn authenticated_forwarding_uses_only_trusted_identity_and_safe_headers() {
    use crate::proxy::{self, ProxyState};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let data = web::Data::new(calls.clone());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let backend = HttpServer::new(move || App::new().app_data(data.clone()).route("/v1/pedidos", web::post().to(
        |req: HttpRequest, body: web::Bytes, calls: web::Data<Arc<AtomicUsize>>| async move {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.headers().get("x-internal-token").unwrap(), "fixture-internal-token");
            assert_eq!(req.headers().get("x-user-id").unwrap(), "verified-user");
            assert_eq!(req.headers().get("x-user-role").unwrap(), "cadastrista");
            assert_eq!(req.headers().get("idempotency-key").unwrap(), "fixture-key");
            assert_eq!(req.headers().get("traceparent").unwrap(), "00-11111111111111111111111111111111-2222222222222222-01");
            assert!(req.headers().get("authorization").is_none());
            assert!(req.headers().get("cookie").is_none());
            assert!(req.headers().get("x-service-name").is_none());
            assert_eq!(req.query_string(), "scope=fixture");
            assert_eq!(body.as_ref(), br#"{"texto":"fixture"}"#);
            HttpResponse::Accepted().insert_header(("x-upstream-secret", "do-not-forward"))
                .json(json!({"pedido_id": "fixture-request"}))
        }))).workers(1).disable_signals().listen(listener).unwrap().run();
    let backend_handle = backend.handle();
    actix_web::rt::spawn(backend);
    let (verifier, _, keys_handle) = keys_server().await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(AuthState(Some(verifier))))
            .app_data(web::Data::new(
                ProxyState::parse(&format!("http://{address}"), "fixture-internal-token").unwrap(),
            ))
            .app_data(web::PayloadConfig::new(proxy::MAX_REQUEST_BYTES))
            .wrap(from_fn(authenticate))
            .route("/v1/{tail:.*}", web::to(proxy::forward)),
    )
    .await;
    let valid = token(&claims(), "key1");
    let request = test::TestRequest::post()
        .uri("/v1/pedidos?scope=fixture")
        .insert_header(("authorization", format!("Bearer {valid}")))
        .insert_header(("x-user-id", "forged"))
        .insert_header(("x-user-role", "servico"))
        .insert_header(("x-internal-token", "forged"))
        .insert_header(("x-service-name", "worker-service"))
        .insert_header(("cookie", "sensitive=fixture"))
        .insert_header(("idempotency-key", "fixture-key"))
        .insert_header((
            "traceparent",
            "00-11111111111111111111111111111111-2222222222222222-01",
        ))
        .insert_header(("content-type", "application/json"))
        .set_payload(br#"{"texto":"fixture"}"#.as_slice())
        .to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert!(response.headers().get("x-upstream-secret").is_none());
    assert_eq!(
        test::read_body_json::<Value, _>(response).await["pedido_id"],
        "fixture-request"
    );
    let response = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/v1/eventos")
            .insert_header(("authorization", format!("Bearer {valid}")))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/v1/pedidos")
            .insert_header(("authorization", format!("Bearer {valid}")))
            .set_payload(vec![b'x'; proxy::MAX_REQUEST_BYTES + 1])
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    backend_handle.stop(true).await;
    keys_handle.stop(true).await;
}
