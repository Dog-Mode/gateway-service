# Gateway service

## Owner

Matheus (@matheusluciano99). The owner chooses the stack and service conventions.

The team's M1 assignment is API Gateway and communication between microservices, assigned to Bolívia.
The canonical team responsibility map is in the parent repository's `AGENTS.md`.

## Responsibility

Public entry point for the web client. Authenticate incoming requests and route them to the
appropriate services, following the parent repository's architecture rules. Domain services remain
responsible for their own authorization checks and business rules.

M1 coordinates communication between services. Iran (M2) owns Auth and CI/CD; integrate the agreed
authentication contract at the gateway. The engineering pair helps each other with architecture
and software engineering.

The Actix server currently exposes only public `GET /health`. Authentication and upstream forwarding
await agreed contracts with M2/M3; no business route is installed.

## Stack

Rust (edition 2024), Actix Web 4, Cargo, Serde, and `log`/`env_logger`.
Use Rust 1.97.0, matching the Docker build. Exact dependency resolutions are in `Cargo.lock`.

## Commands

- Build: `cargo build --locked`.
- Run: `cargo run --locked` (defaults to `127.0.0.1:8080`).
- Test: `cargo test --locked` (health/routing and configuration tests).
- Container: `docker build -t dogmode-gateway .`; `docker run --rm -p 127.0.0.1:8080:8080 dogmode-gateway`.
- Integration from the parent repository: `docker compose up --build`.
- Lint: TBD — no project lint configuration is defined yet.

## Layout and configuration

`src/main.rs` starts the server and logging; `src/config.rs` parses environment configuration;
`src/controllers/health.rs` owns the health response. Add service-layer modules when they have work
to perform. There is no database or repository layer.

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_BIND_ADDR` | `127.0.0.1:8080` | IPv4 or bracketed IPv6 socket address; invalid values fail startup |
| `RUST_LOG` | `info` | Log filter used by `env_logger` |

`.env.example` documents the variables; the application does not load dotenv files. Docker/Compose
set the bind address to `0.0.0.0:8080`. Parent Compose publishes on host loopback using `GATEWAY_PORT`
(default 8080); this variable belongs to Compose, not the Rust process. Access logs include status,
size, duration, and incoming `traceparent`, not URLs, query strings, authorization headers, or bodies.
Trace generation and outbound propagation belong with the future authenticated forwarding path.

## Conventions

TBD — service-specific conventions await the owner's decision. The parent repository's architecture
rules and non-optional engineering invariants apply.

## Contracts

The current API contract is [`openapi.json`](openapi.json): public `GET /health` returns
`200 application/json` with `{"status":"ok"}`. This is liveness, not readiness of other services.
Authentication integration and upstream contracts still require agreement with the affected owners.

Coordinate identity and authentication with Iran (M2), and agent invocation, responses, and errors
with Miqueias and Yuri (M3). Miqueias owns the write agent (`POST`, `PUT`, `DELETE`), its guardrails,
the database query tool, and API-triggered execution. Yuri owns the read agent (`GET`), its guardrails,
and RAG. These responsibilities do not yet define separate agent services or API paths.

The service ships a dependency-free health endpoint, Dockerfile, example environment file, and OpenAPI
contract. The parent Compose stack currently starts only the gateway; no broker has been selected.

## Data

No persistent store in this bootstrap. Future persistence requirements are TBD. Never access another
service's database.
