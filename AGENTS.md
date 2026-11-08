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

The Actix server exposes public `GET /health` and authenticates all other requests against Cognito.
Authenticated `/v1/*` requests forward to Cadastro when configured. The only human role is User,
mapped from signed group `User` to Cadastro's internal `cadastrista` value. Machine identities remain
separate. Frontend URLs, browser login and enrollment are pending; domain services retain authorization.

## Stack

Rust (edition 2024), Actix Web 4, Cargo, Serde, jsonwebtoken (AWS-LC), reqwest (Rustls), and `log`/`env_logger`.
Use Rust 1.97.0, matching the Docker build. Exact dependency resolutions are in `Cargo.lock`.

## Commands

- Build: `cargo build --locked`.
- Run: `cargo run --locked` (defaults to `127.0.0.1:8080`).
- Test: `cargo test --locked` (authentication, JWKS, forwarding, health and configuration).
- Live identity smoke: `python3 scripts/verify_cognito.py --help` (AWS CLI; disposable test user/client).
- Container: `docker build -t dogmode-gateway .`; `docker run --rm -p 127.0.0.1:8080:8080 dogmode-gateway`.
- Integration from the parent repository: `docker compose up --build`.
- CI/CD: `.github/workflows/ci-cd.yaml`; setup variables and deployment limits are in `README.md`.
- Lint: TBD — no project lint configuration is defined yet.

## Layout and configuration

`src/main.rs` wires the server; `config.rs` parses listener/Cognito settings; `auth.rs` verifies tokens
and owns the JWKS cache; `proxy.rs` forwards authenticated calls; `controllers/health.rs` owns liveness.
`users.rs` owns the optional PostgreSQL application-user registry.

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_BIND_ADDR` | `127.0.0.1:8080` | IPv4 or bracketed IPv6 socket address; invalid values fail startup |
| `RUST_LOG` | `info` | Log filter used by `env_logger` |
| `COGNITO_ISSUER` | empty | Cognito HTTPS pool issuer; set together with app client ID |
| `COGNITO_LOGIN_URL` | empty | Trusted managed Cognito HTTPS login origin; required when the user registry is enabled |
| `COGNITO_APP_CLIENT_ID` | empty | Allowed access-token client_id; set together with issuer |
| `CADASTRO_SERVICE_URL` | empty | Trusted Cadastro HTTP(S) origin; empty disables forwarding |
| `INTERNAL_SERVICE_TOKEN` | empty | Server-side shared secret, required when forwarding is enabled |
| `GATEWAY_USERS_DATABASE_URL` | empty | Scoped PostgreSQL URL from Secrets Manager; configure with CA file |
| `GATEWAY_USERS_CA_FILE` | empty | Trusted root bundle path; production image provides `/app/rds-ca-bundle.crt` |

`.env.example` documents the variables; the application does not load dotenv files. Docker/Compose
set the bind address to `0.0.0.0:8080`. Parent Compose publishes on host loopback using `GATEWAY_PORT`
(default 8080); this variable belongs to Compose, not the Rust process. Access logs include status,
size, duration, and incoming `traceparent`, not URLs, query strings, authorization headers, or bodies.
Supplied traceparent is forwarded; generation when absent remains pending.

## Conventions

TBD — service-specific conventions await the owner's decision. The parent repository's architecture
rules and non-optional engineering invariants apply.

## Contracts

The API contract is [`openapi.json`](openapi.json). Public `GET /health` returns
`200 application/json` with `{"status":"ok"}` and has no dependency. Other paths require Cognito access
tokens and group User. `/v1/*` forwards with trusted identity; operation contracts belong to Cadastro.
The parent `contracts/identity.md` documents User and technical identities, failure behavior and limits.

Coordinate identity and authentication with Iran (M2), and agent invocation, responses, and errors
with Miqueias and Yuri (M3). Miqueias owns the write agent (`POST`, `PUT`, `DELETE`), its guardrails,
the database query tool, and API-triggered execution. Yuri owns the read agent (`GET`), its guardrails,
and RAG. These responsibilities do not yet define separate agent services or API paths.

The service ships a dependency-free health endpoint, Dockerfile, example environment file, and OpenAPI
contract. Parent Compose injects Cognito/forwarding settings and includes Cadastro, worker and PostgreSQL.
No broker has been selected. Frontend login/CORS, real browser URLs and enrollment remain pending.

## Data

The gateway owns only its application-user registry in RDS. `gateway.application_users` stores
verified Cognito issuer/subject, name/email from the trusted Cognito userInfo endpoint, and database-generated creation/last-seen timestamps. Missing names remain NULL; email verification is not inferred. Cognito remains
the authentication/role authority. Material/PDM data stay in S3 through their owning services.
Never access another service's store. No passwords or bearer/refresh tokens enter this table.

`GATEWAY_USERS_DATABASE_URL` and `GATEWAY_USERS_CA_FILE` enable the registry together. A configured
registry records the User only after full JWT/group validation and before forwarding. SQL/connection
failure returns503 and blocks the domain operation; health stays independent. Empty settings preserve
standalone development. URL query/fragment overrides are rejected; TLS requires full certificate and
hostname verification. The production image provides `/app/rds-ca-bundle.crt`.

Apply the ordered SQL files in `migrations/` with the dedicated owner before enabling runtime access.
The runtime role gets schema USAGE, table SELECT/INSERT, and UPDATE(last_seen_at, name, email) only; it must not
own the schema/table or hold DELETE/DDL/role-management privileges. Runtime never runs migrations.
Pool maximum5, acquisition and total query bounds3s; repeated/concurrent calls upsert one identity.
The database is optional locally but required by the integrated cloud configuration. AWS user-schema
bootstrap, scoped secret injection and actual RDS identity flow remain part of parent#78.

## Saneamento routing
`SANEAMENTO_SERVICE_URL` configures a second trusted origin. `/saneamento/api/*` allows only the
Saneamento upload/job/status/events/output routes and preserves their payloads. Cognito User and
trusted internal identity are required. Limits: 51 MiB request, 64 MiB response, 120 seconds; Cadastro
limits stay unchanged. `proxy.rs` tests cover the route allowlist and trusted headers with real HTTP.
