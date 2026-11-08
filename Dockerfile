FROM rust:1.97.0-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/gateway-service /usr/local/bin/gateway-service
ADD https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem /app/rds-ca-bundle.crt
RUN chmod 0444 /app/rds-ca-bundle.crt
ENV GATEWAY_BIND_ADDR=0.0.0.0:8080 RUST_LOG=info
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["gateway-service"]
