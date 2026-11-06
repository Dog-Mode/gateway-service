# Gateway service

## Owner

Matheus (@matheusluciano99). The owner chooses the stack and service conventions.

## Responsibility

Public entry point for the web client. Authenticate incoming requests and route them to the
appropriate services, following the parent repository's architecture rules. Domain services remain
responsible for their own authorization checks and business rules.

This repository currently contains setup documentation only; no gateway runtime exists yet.

## Stack

TBD — language, framework, runtime version, and package manager await the owner's decision.

## Commands

TBD — install, run, test, and lint commands will be defined with the implementation.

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
