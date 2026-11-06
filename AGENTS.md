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

This repository contains the default Cargo binary scaffold; no HTTP gateway is implemented yet.

## Stack

Rust (edition 2024), managed with Cargo. Actix Web was chosen by Matheus but is not installed yet.
The scaffold was built with Rust 1.97.0. No toolchain version is pinned yet.

## Commands

- Build: `cargo build --locked`.
- Run: `cargo run --locked` (currently prints `Hello, world!` and exits).
- Test: `cargo test --locked` (no tests exist yet).
- Lint: TBD — no project lint configuration is defined yet.

## Conventions

TBD — service-specific conventions await the owner's decision. The parent repository's architecture
rules and non-optional engineering invariants apply.

## Contracts

TBD — routes, authentication integration, and upstream contracts require agreement with the
affected service owners. No API contract is published yet.

Coordinate identity and authentication with Iran (M2), and agent invocation, responses, and errors
with Miqueias and Yuri (M3). Miqueias owns the write agent (`POST`, `PUT`, `DELETE`), its guardrails,
the database query tool, and API-triggered execution. Yuri owns the read agent (`GET`), its guardrails,
and RAG. These responsibilities do not yet define separate agent services or API paths.

The implementation must provide a dependency-free `GET /health`, a Dockerfile, an example environment
file, and an OpenAPI contract before it is integrated into the parent's Docker Compose stack.

## Data

TBD — persistence requirements have not been decided. Never access another service's database.
