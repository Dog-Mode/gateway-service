# Gateway service

## Owner

Bolívia (Matheus, @matheusluciano99), M1. Owns the API Gateway and cross-service communication.
Works with Iran (M2) on architecture and software engineering. The owner chooses the stack and conventions.

## Responsibility

Public entry point for the web client. Validate incoming identity using the contract owned by
`auth-service` (Iran), and route materials requests to `worker-service` (Miqueias and Yuri).
Coordinate service communication: timeouts, correlation, error propagation and bounded retries for
idempotent operations. Strip untrusted client identity headers before forwarding verified identity.
Domain services still verify identity and authorize every non-health operation themselves.

Do not host agents, decide material identity, execute SQL, or own user credentials. Auth owns identity;
the worker owns materials, requests, evidence and decisions. Iran coordinates CI/CD, including this repo.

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

Agree identity propagation with Iran and query/command routing with Miqueias and Yuri. The whiteboard's
GET and POST/PUT/DELETE lanes describe intent, not final paths or payloads. API-triggered worker execution
may be synchronous or asynchronous; that choice is still TBD. Never report a write as successful before
the worker confirms persistence. Authentication failure must not fall through to anonymous access.

The implementation must provide a dependency-free `GET /health`, a Dockerfile, an example environment
file, and an OpenAPI contract before it is integrated into the parent's Docker Compose stack.

## Data

No materials or credential store, and no ETL imports. Technical persistence requirements are TBD.
Never access another service's database. Configuration, logs and telemetry must not expose secrets.
