# Gateway service

## Owner

Matheus (@matheusluciano99). The owner chooses the stack and service conventions.

## Responsibility

Public entry point for the web client. Authenticate incoming requests and route them to the
appropriate services, following the parent repository's architecture rules. Domain services remain
responsible for their own authorization checks and business rules.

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

The implementation must provide a dependency-free `GET /health`, a Dockerfile, an example environment
file, and an OpenAPI contract before it is integrated into the parent's Docker Compose stack.

## Data

TBD — persistence requirements have not been decided. Never access another service's database.
