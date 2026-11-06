mod config;
mod controllers;

use std::io;

use actix_web::{App, HttpServer, middleware::Logger};

#[actix_web::main]
async fn main() -> io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let address = config::bind_address().inspect_err(|error| {
        log::error!("Invalid gateway configuration: {error}");
    })?;

    let server = HttpServer::new(|| {
        App::new()
            .wrap(Logger::new("status=%s bytes=%b duration_ms=%D traceparent=%{traceparent}i"))
            .service(controllers::health::health)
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
