# Gateway service

Rust + Actix Web gateway for DogMode. The initial server provides `GET /health`; authentication and
upstream routing will be added after their contracts are agreed with M2/M3.

## Run locally

Use Rust 1.97.0 and Cargo:

```bash
cargo run --locked
curl --fail http://127.0.0.1:8080/health
```

The response is `{"status":"ok"}`. To change the listener or logging:

```bash
GATEWAY_BIND_ADDR=127.0.0.1:9090 RUST_LOG=info cargo run --locked
```

`GATEWAY_BIND_ADDR` defaults to `127.0.0.1:8080`, supports IPv4 and bracketed IPv6, and rejects invalid
values at startup. `RUST_LOG` defaults to `info`. `.env.example` is a reference; no dotenv file is
automatically loaded. The server uses Actix's graceful shutdown on SIGTERM/Ctrl-C.

## Build and test

```bash
cargo build --locked
cargo test --locked
```

Tests cover the health response, unsupported requests, and address parsing. There is no CI workflow yet.

## Docker

```bash
docker build -t dogmode-gateway .
docker run --rm -p 127.0.0.1:8080:8080 dogmode-gateway
```

Or, from the parent DogMode repository:

```bash
docker compose up --build
```

The container runs as UID/GID 10001, listens on `0.0.0.0:8080`, and requires no external service.
Compose publishes it only on host loopback, on port 8080 by default. If that port is occupied, run
`GATEWAY_PORT=18080 docker compose up --build` and use `http://127.0.0.1:18080/health`.
`GATEWAY_PORT` belongs to the parent's Compose configuration; `GATEWAY_BIND_ADDR` configures native runs.
Stop with `docker compose down`.

See [openapi.json](openapi.json) for the API and [AGENTS.md](AGENTS.md) for ownership and implementation
notes. Health indicates that this process is running; it does not check Auth or worker availability.
