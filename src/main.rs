mod auth;
mod config;
mod controllers;
mod proxy;
mod users;

use std::io;

use actix_web::{
    App, HttpServer,
    middleware::{Logger, from_fn},
    web,
};

#[actix_web::main]
async fn main() -> io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let address = config::bind_address().inspect_err(|error| {
        log::error!("Invalid gateway configuration: {error}");
    })?;

    let users = users::UserStore::from_env()?;
    let authentication = config::auth_config()
        .and_then(|config| config.map(|config| {
            let profile_url = if users.is_some() {
                Some(config::userinfo_url(&config::optional_env("COGNITO_LOGIN_URL")?, &config.issuer)?)
            } else { None };
            let mut verifier = auth::Verifier::new(config)?;
            verifier.userinfo_url = profile_url;
            Ok::<_, io::Error>(verifier)
        }).transpose())
        .inspect_err(|error| log::error!("Invalid authentication configuration: {error}"))?;
    let authentication = web::Data::new(auth::AuthState(authentication));
    let upstream = web::Data::new(
        proxy::ProxyState::from_env()
            .inspect_err(|error| log::error!("Invalid forwarding configuration: {error}"))?,
    );
    let saneamento = web::Data::new(proxy::SaneamentoState::from_env()?);

    let users = web::Data::new(users::UserStoreState(users));

    let server = HttpServer::new(move || {
        App::new()
            .app_data(authentication.clone())
            .app_data(upstream.clone())
            .app_data(saneamento.clone())
            .app_data(users.clone())
            .app_data(web::PayloadConfig::new(proxy::MAX_REQUEST_BYTES))
            .wrap(from_fn(auth::authenticate))
            .wrap(Logger::new(
                "status=%s bytes=%b duration_ms=%D traceparent=%{traceparent}i",
            ))
            .service(controllers::health::health)
            .route("/v1/{tail:.*}", web::to(proxy::forward))
            .service(
                web::resource("/saneamento/api/{tail:.*}")
                    .app_data(web::PayloadConfig::new(proxy::MAX_UPLOAD_BYTES))
                    .route(web::to(proxy::forward_saneamento)),
            )
    })
    .bind(address)
    .inspect_err(|error| {
        log::error!("Failed to bind gateway listener: {error}");
    })?;

    log::info!("Gateway listening on {:?}", server.addrs());
    server.run().await.inspect_err(|error| {
        log::error!("Gateway server stopped with an error: {error}");
    })
}
