# Gateway service

Rust + Actix Web gateway for DogMode. Public `GET /health` reports process liveness. Other requests
require a verified Cognito access token with the administrator-managed `User` group; `/v1/*` forwards
to Cadastro when configured. Domain services enforce their own permissions and approved-write rules.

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

Tests generate ephemeral RSA keys in memory and cover signed tokens, expiry/issuer/client/type/group
checks, key rotation/outages, header spoofing, bounded forwarding, health and configuration.
GitHub Actions runs these tests and verifies the production container through
[ci-cd.yaml](.github/workflows/ci-cd.yaml).

## CI/CD

The single workflow tests every push and PR to `main`, then builds the existing Dockerfile and checks
health, non-root/read-only execution and fail-closed behavior without application credentials.
Deployment loads that exact tested image artifact; only `main` can deploy during normal operation.
Official actions are pinned to commit hashes. No separate CI/CD helper scripts are required.

Configure these public repository variables from the infrastructure stack outputs and verified account:

| Variable | Value |
| --- | --- |
| `AWS_REGION` | Deployment region (`us-east-1`) |
| `AWS_ACCOUNT_ID` | Verified team account ID |
| `AWS_ROLE_ARN` | `GatewayDeployRoleArn` from `dogmode-dev-gateway-delivery` |
| `GATEWAY_STACK_NAME` | Existing gateway stack (`dogmode-dev-backend`) |

AWS credentials come from GitHub OIDC and expire; no AWS access-key secrets are stored. PR jobs have no
OIDC permission. Initial live verification can temporarily enable the exact setup branch through
`GATEWAY_BOOTSTRAP_REF` and matching AWS trust; remove both allowances before completing setup.

Deployments are serialized and reject stale source revisions. Each run publishes a unique immutable
ECR tag, then updates only `GatewayImageDigest` using the current CloudFormation template and previous
parameter values. A change set affecting anything beyond the gateway task definition and service is
rejected. Failed stack updates, rollback and an unexpected deployed digest fail the job.

ECS service/container health verifies the remote rollout; the workflow does not open gateway ingress
to GitHub runners. This deploys only the existing development gateway. Authentication settings,
frontend, domain services and databases need their separate integration tasks.

For rollback, deploy a previously verified image digest through the parent repository's
`infra/fargate/README.md` change-set procedure. Never register/update the service directly outside
CloudFormation. Retained images, one-day test artifacts and running Fargate resources consume storage
or compute; a passed workflow does not establish production availability.

## Authentication and forwarding

Set both `COGNITO_ISSUER` (the pool issuer output) and `COGNITO_APP_CLIENT_ID` to enable authentication.
Leave both empty for health-only development: non-health requests return 503. A partial or malformed
configuration fails startup. Startup/health never fetch Cognito keys.

Only RS256 access tokens from that issuer/client with group `User` are accepted. ID tokens,
resource-bound audiences, expired/future tokens and caller-provided key URLs are rejected. JWKS is
cached for an hour with a 30-second refresh cooldown, a 64 KiB limit and a 3-second request timeout.
Responses are generic 401/403/503; request tokens and query strings are not logged by gateway code.

Set `CADASTRO_SERVICE_URL` to the internal HTTP(S) origin and `INTERNAL_SERVICE_TOKEN` to the same
secret configured in Cadastro. With a blank URL, forwarding remains disabled even if a shared token
exists. An enabled origin requires a valid token. Requests are limited to 1 MiB, responses to 2 MiB,
and upstream calls to 30 seconds. Redirects are never followed. Browser identity headers are discarded;
only verified `sub`, internal role `cadastrista` (User), and the server-side token establish identity.
Only Content-Type, Accept, Idempotency-Key and supplied traceparent are forwarded from the caller.
Cookies and Authorization are not forwarded. Human access to `/v1/eventos` is forbidden.

The sole human role is User. The legacy internal spelling `cadastrista` preserves Cadastro's analyst
capabilities; `solicitante` is no longer an auth role. Original authorship checks and the technical
`servico` identity remain separate. No frontend CORS origins are guessed or allowed globally.

To verify real Cognito tokens against a disposable Cadastro instance after building:

```bash
python3 scripts/verify_cognito.py --profile PROFILE --expected-account ACCOUNT --pool-id POOL --cadastro-url URL
```

Set `INTERNAL_SERVICE_TOKEN` in the process environment first. The check requires the AWS CLI and
Cognito permissions, suppresses email, and creates then deletes a temporary non-OAuth client and a
synthetic user. Credentials/tokens are not printed; CLI request files are temporary and owner-only.
It does not create or modify materials. Do not run database fixture tests against a real database.

Browser code/PKCE, real callback/logout URLs, CORS origins and actual-user enrollment remain debt.
Offline JWT verification continues accepting an issued access token until expiry (plus 30 seconds of
clock tolerance), even after group removal or logout. The planned web client uses 15-minute access
tokens. Unknown signing keys can take up to 30 seconds to become usable after rotation.

## Docker

```bash
docker build -t dogmode-gateway .
docker run --rm -p 127.0.0.1:8080:8080 dogmode-gateway
```

Or, from the parent DogMode repository:

```bash
docker compose up --build
```

The container runs as UID/GID 10001, listens on `0.0.0.0:8080`, and includes trusted CA certificates.
Only health works without authentication settings; authenticated requests require Cognito signing keys.
Compose publishes it only on host loopback, on port 8080 by default. If that port is occupied, run
`GATEWAY_PORT=18080 docker compose up --build` and use `http://127.0.0.1:18080/health`.
`GATEWAY_PORT` belongs to the parent's Compose configuration; `GATEWAY_BIND_ADDR` configures native runs.
Stop with `docker compose down`.

See [openapi.json](openapi.json) for the API and [AGENTS.md](AGENTS.md) for ownership and implementation
notes. Health indicates that this process is running; it does not check Auth or worker availability.

## Saneamento integration

Set `SANEAMENTO_SERVICE_URL` to the internal service origin and `INTERNAL_SERVICE_TOKEN` to the
same server-side secret configured there. Authenticated User calls to `/saneamento/api/*` preserve
Saneamento's `/api/*` payloads and only allow health/status, upload, job creation, events and the four
output filenames. Requests allow 51 MiB including multipart overhead; responses allow 64 MiB and
calls time out after 120 seconds. Cadastro retains its 1 MiB/2 MiB/30-second limits.
The gateway replaces caller identity with the verified subject and `cadastrista` role. Incoming
internal credentials, cookies and bearer tokens never reach the domain service. The frontend uses
its existing `GATEWAY_URL` for both services. Browser login remains task #71.


## Authenticated application users (prepared for RDS)

Cognito remains the login and group authority. When both `GATEWAY_USERS_DATABASE_URL` and
`GATEWAY_USERS_CA_FILE` are configured, configure the trusted managed `COGNITO_LOGIN_URL` too. The gateway retrieves Cognito userInfo, binds its subject to the verified access token, and upserts name/email into `gateway.application_users` after
validating the access token and User group, before forwarding a protected request. Keys are the
verified issuer and subject; timestamps come from PostgreSQL. Repeated/concurrent calls keep one row.
No browser-supplied user identity, password, bearer token or refresh token is stored.

Use the user-only database and scoped runtime role provisioned by the infrastructure workflow.
A separate owner applies `migrations/001_application_users.sql`; runtime does not create schemas or
run migrations. Grant schema USAGE, table SELECT/INSERT, and UPDATE(last_seen_at) only. Never grant
the runtime role table ownership, DELETE, arbitrary UPDATE, DDL or role management.

URLs must include username/password, host and database, without query or fragment. The driver always
requires hostname/certificate verification using the supplied CA bundle. The image contains the
public AWS RDS root bundle at `/app/rds-ca-bundle.crt`. Inject the URL from Secrets Manager, rather
than a plaintext environment value in a deployed task definition. Pool maximum5; acquisition/total
query bounds3s. A failed configured registry returns503 before a domain operation; health is public
and independent. Both settings empty retain standalone development without a database.

Verification:19 ordinary gateway tests pass. Two explicitly opt-in tests passed against disposable
PostgreSQL/TLS with a restricted role: concurrent upserts, auth rejection without insertion, stored
identity, unavailable-store503 before handler execution, health after database failure, rejected
DELETE/identity UPDATE/DDL, wrongCA and wronghostname rejection. These are not live RDS checks.
Run these with `cargo test --locked -- --ignored`, supplying `GATEWAY_USERS_TEST_URL`,
`GATEWAY_USERS_TEST_CA` and `GATEWAY_USERS_TEST_BAD_HOST` only for a disposable database.
