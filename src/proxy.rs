use std::{io, time::Duration};

use actix_web::{HttpMessage, HttpRequest, HttpResponse, http::StatusCode, web};

use crate::{auth::VerifiedIdentity, config::optional_env};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_UPLOAD_BYTES: usize = 51 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

pub struct ProxyState(Option<Proxy>);
pub struct SaneamentoState(ProxyState);

impl SaneamentoState {
    pub fn from_env() -> io::Result<Self> {
        ProxyState::parse(
            &optional_env("SANEAMENTO_SERVICE_URL")?,
            &optional_env("INTERNAL_SERVICE_TOKEN")?,
        )
        .map(Self)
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
                "Service URL must be an HTTP(S) origin and INTERNAL_SERVICE_TOKEN must be set",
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

fn saneamento_path_allowed(method: &str, path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    let valid_id = |id: &str| {
        let b = id.as_bytes();
        b.len() == 23
            && b[8] == b'T'
            && b[15] == b'Z'
            && b[16] == b'-'
            && b[..8].iter().chain(b[9..15].iter()).all(u8::is_ascii_digit)
            && b[17..]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    };
    match parts.as_slice() {
        ["", "api", "saude" | "fontes" | "vigente"] => method == "GET",
        ["", "api", "consolidacoes"] => method == "POST",
        ["", "api", "saneamentos", id, "aprovar"] => method == "POST" && valid_id(id),
        ["", "api", "arquivos"] => method == "POST",
        ["", "api", "saneamentos"] => matches!(method, "GET" | "POST"),
        ["", "api", "saneamentos", id] => method == "GET" && valid_id(id),
        ["", "api", "saneamentos", id, "eventos"] => method == "GET" && valid_id(id),
        ["", "api", "saneamentos", id, "arquivos", name] => {
            method == "GET"
                && valid_id(id)
                && matches!(
                    *name,
                    "base_sanitizada.xlsx"
                        | "log_decisoes.jsonl.gz"
                        | "antes_depois.jsonl.gz"
                        | "manifest.json"
                        | "base_materiais.csv"
                        | "mapa_codigos.csv"
                )
        }
        _ => false,
    }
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
    let path = if saneamento {
        let path = req.uri().path().strip_prefix("/saneamento").unwrap_or("");
        if !saneamento_path_allowed(req.method().as_str(), path) {
            return failure(StatusCode::NOT_FOUND, "unsupported_path");
        }
        path
    } else {
        req.uri().path()
    };
    let Some(proxy) = state.0.as_ref() else {
        return failure(StatusCode::SERVICE_UNAVAILABLE, "upstream_not_configured");
    };
    let mut url = proxy.base.clone();
    url.set_path(path);
    url.set_query(req.uri().query());
    if !saneamento && !url.path().starts_with("/v1/") {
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
    if saneamento {
        request = request.timeout(Duration::from_secs(120));
    }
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
                    MAX_DOWNLOAD_BYTES
                } else {
                    MAX_RESPONSE_BYTES
                },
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

async fn read_response(mut response: reqwest::Response, limit: usize) -> HttpResponse {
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
    fn saneamento_only_exposes_supported_methods_and_paths() {
        for (method, path) in [
            ("GET", "/api/saude"),
            ("POST", "/api/arquivos"),
            ("POST", "/api/saneamentos"),
            ("GET", "/api/saneamentos/20261108T042132Z-a1f332/eventos"),
            (
                "GET",
                "/api/saneamentos/20261108T042132Z-a1f332/arquivos/base_sanitizada.xlsx",
            ),
        ] {
            assert!(saneamento_path_allowed(method, path), "{path}");
        }
        for (method, path) in [
            ("DELETE", "/api/saneamentos"),
            ("GET", "/api/arquivos"),
            ("GET", "/api/docs"),
            ("GET", "/api/saneamentos/../saude"),
            ("GET", "/api/saneamentos/%2e%2e/saude"),
            (
                "GET",
                "/api/saneamentos/20261108T042132Z-a1f332/arquivos/secret.txt",
            ),
        ] {
            assert!(!saneamento_path_allowed(method, path), "{path}");
        }
    }

    #[actix_web::test]
    async fn saneamento_uploads_and_downloads_preserve_only_trusted_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = HttpServer::new(|| {
            App::new()
                .app_data(web::PayloadConfig::new(MAX_UPLOAD_BYTES))
                .default_service(web::to(|req: HttpRequest, body: web::Bytes| async move {
                    assert_eq!(req.path(), "/api/arquivos");
                    assert_eq!(
                        req.headers().get("x-internal-token").unwrap(),
                        "trusted-token"
                    );
                    assert_eq!(req.headers().get("x-user-id").unwrap(), "verified-user");
                    assert_eq!(req.headers().get("x-user-role").unwrap(), "cadastrista");
                    assert!(!req.headers().contains_key("authorization"));
                    assert!(!req.headers().contains_key("cookie"));
                    assert_eq!(body.len(), MAX_REQUEST_BYTES + 1);
                    HttpResponse::Ok()
                        .insert_header(("content-disposition", "attachment; filename=result.xlsx"))
                        .body(vec![0u8; MAX_RESPONSE_BYTES + 1])
                }))
        })
        .workers(1)
        .disable_signals()
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let state = web::Data::new(SaneamentoState(
            ProxyState::parse(&format!("http://{address}"), "trusted-token").unwrap(),
        ));
        let req = actix_test::TestRequest::post()
            .uri("/saneamento/api/arquivos")
            .insert_header(("x-user-id", "forged"))
            .insert_header(("x-internal-token", "forged"))
            .insert_header(("authorization", "Bearer secret"))
            .insert_header(("cookie", "secret=secret"))
            .to_http_request();
        req.extensions_mut().insert(VerifiedIdentity {
            subject: "verified-user".to_owned(),
        });
        let response = forward_saneamento(
            req,
            web::Bytes::from(vec![0u8; MAX_REQUEST_BYTES + 1]),
            state,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        assert!(response.headers().contains_key("content-disposition"));
        assert_eq!(
            actix_web::body::to_bytes(response.into_body())
                .await
                .unwrap()
                .len(),
            MAX_RESPONSE_BYTES + 1
        );
        handle.stop(false).await;
    }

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
