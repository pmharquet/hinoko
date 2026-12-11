# syntax=docker/dockerfile:1
# Targets: `hub` (API + web UI) and `agent` (metrics collector).

FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-slim-trixie AS chef
RUN cargo install cargo-chef --locked
WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
# Dependencies are built in their own layer, cached until Cargo.lock changes.
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --bin hinoko-hub --bin hinoko-agent

FROM gcr.io/distroless/cc-debian13:nonroot AS hub
COPY --from=builder /src/target/release/hinoko-hub /usr/local/bin/hinoko-hub
COPY --from=web /web/dist /app/web
ENV HINOKO_WEB_DIR=/app/web \
    HINOKO_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hinoko-hub"]

FROM gcr.io/distroless/cc-debian13:nonroot AS agent
COPY --from=builder /src/target/release/hinoko-agent /usr/local/bin/hinoko-agent
ENTRYPOINT ["/usr/local/bin/hinoko-agent"]
