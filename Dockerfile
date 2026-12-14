# syntax=docker/dockerfile:1
# Targets: `hub` (API + web UI) and `agent` (metrics collector);
# `hub-vpn` (hub + WireGuard tools) for docker-compose.vpn.yml;
# `rust-dev` and `web-dev` for docker-compose.dev.yml.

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

# Development images, used by docker-compose.dev.yml: `docker compose watch`
# syncs source changes in, and cargo's target dir lives in a volume.
FROM rust:1-slim-trixie AS rust-dev
# git for the agent's projects (see the `agent` target); procps (top, ps) for
# its terminals, which run in this container on the development stack.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates

FROM node:22-alpine AS web-dev
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./

FROM gcr.io/distroless/cc-debian13:nonroot AS hub
COPY --from=builder /src/target/release/hinoko-hub /usr/local/bin/hinoko-hub
COPY --from=web /web/dist /app/web
ENV HINOKO_WEB_DIR=/app/web \
    HINOKO_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hinoko-hub"]

# Hub for VPN mode (docker-compose.vpn.yml): same binary, plus `ip` and `wg`
# to drive its kernel WireGuard interface. It runs as root because `ip` drops
# file capabilities for other users; the compose file grants it NET_ADMIN and
# NET_BIND_SERVICE only.
FROM debian:trixie-slim AS hub-vpn
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hinoko-hub /usr/local/bin/hinoko-hub
COPY --from=web /web/dist /app/web
ENV HINOKO_WEB_DIR=/app/web \
    HINOKO_BIND=0.0.0.0:8080
EXPOSE 8080 51820/udp
ENTRYPOINT ["/usr/local/bin/hinoko-hub"]

# The agent runs as root to read the folders of the server's users. It runs
# git as the owner of each repository, with the server's git, or with this one
# when the server has none.
FROM debian:trixie-slim AS agent
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hinoko-agent /usr/local/bin/hinoko-agent
ENTRYPOINT ["/usr/local/bin/hinoko-agent"]
