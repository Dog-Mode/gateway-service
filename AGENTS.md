# Gateway service

## Integrated runtime handoff

Authenticated /api/saneamento/* forwards to SANEAMENTO_SERVICE_URL as /api/* with trusted internal
identity. Upload/response bounds are 64 MiB on that scope; Cadastro retains its smaller limits.
Presigned 307 redirects are accepted only for HTTPS amazonaws.com destinations. Internal services
must remain private. Cognito behavior and the User group requirement stay enforced by the gateway.
The test-only local OIDC endpoint is compiled exclusively inside cfg(test); it is not a runtime
auth bypass. Deployment handoff and verification limits: parent docs/deploy/REPASSE-MATHEUS.md.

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
There is no database or repository layer.

| Variable | Default | Meaning |
|---|---|---|
| `GATEWAY_BIND_ADDR` | `127.0.0.1:8080` | IPv4 or bracketed IPv6 socket address; invalid values fail startup |
| `RUST_LOG` | `info` | Log filter used by `env_logger` |
| `COGNITO_ISSUER` | empty | Cognito HTTPS pool issuer; set together with app client ID |
| `COGNITO_APP_CLIENT_ID` | empty | Allowed access-token client_id; set together with issuer |
| `CADASTRO_SERVICE_URL` | empty | Trusted Cadastro HTTP(S) origin; empty disables forwarding |
| `INTERNAL_SERVICE_TOKEN` | empty | Server-side shared secret, required when forwarding is enabled |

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

No persistent store in this bootstrap. Future persistence requirements are TBD. Never access another
service's database.

## Disposable browser verification

`cargo test --locked browser_integration_gateway -- --ignored --nocapture` runs a loopback gateway
inside the existing cfg(test) authentication module. It requires `GATEWAY_E2E_DIR` for its generated
identity and `GATEWAY_E2E_UPSTREAM` for a loopback Cadastro fixture; `GATEWAY_E2E_PORT` defaults to
18089. It uses real JWT/JWKS validation and forwarding with an ephemeral signed User identity,
never a production auth bypass. Creating `<GATEWAY_E2E_DIR>/stop` stops it. Generated tokens must
stay in ignored local directories. This is not a Cognito browser-login test. Full instructions
live in the frontend's `docs/integracao-cadastro.md`.
