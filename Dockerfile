# syntax=docker/dockerfile:1
# Targets: `hub` (API + web UI) and `agent` (metrics collector);
# `hub-vpn` (hub + WireGuard tools) for docker-compose.vpn.yml;
# `rust-dev`, `web-dev` and `docs-dev` for docker-compose.dev.yml.
# Base images are pinned by digest, which Dependabot moves weekly
# (.github/dependabot.yml): a build always starts from the same images.

FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS chef
RUN cargo install cargo-chef --version 0.1.78 --locked \
    && cargo install cargo-auditable --version 0.7.8 --locked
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
# `cargo auditable` embeds the list of crates in each binary. The SBOMs of the
# release (.github/workflows/release.yml) read it from there. It wraps only
# the workspace's crates. The dependencies cooked above stay cached.
RUN cargo auditable build --release --bin hinoko-hub --bin hinoko-agent
# The hub's own folder, empty. The `hub` target copies it for its secret key.
RUN mkdir /hub-data

# Development images, used by docker-compose.dev.yml: `docker compose watch`
# syncs source changes in, and cargo's target dir lives in a volume.
FROM rust:1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS rust-dev
# git for the agent's projects (see the `agent` target); procps (top, ps) for
# its terminals, which run in this container on the development stack.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates

FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS web-dev
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./

# The docs site (site/), which reads README.md and docs/ from the folder above.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS docs-dev
WORKDIR /src/site
COPY site/package.json site/package-lock.json ./
RUN npm ci
COPY site/ ./
COPY docs/ /src/docs/
COPY README.md /src/

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS hub
COPY --from=builder /src/target/release/hinoko-hub /usr/local/bin/hinoko-hub
COPY --from=web /web/dist /app/web
# Owned by the image's user. The volume the compose file mounts there starts
# with this owner, so the hub can write its secret key into it.
COPY --from=builder --chown=65532:65532 /hub-data /var/lib/hinoko
ENV HINOKO_WEB_DIR=/app/web \
    HINOKO_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hinoko-hub"]

# Hub for VPN mode (docker-compose.vpn.yml): same binary, plus `ip` and `wg`
# to drive its kernel WireGuard interface. It runs as root because `ip` drops
# file capabilities for other users; the compose file grants it NET_ADMIN and
# NET_BIND_SERVICE only.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS hub-vpn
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
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS agent
# nftables: the agent runs this image's `nft` on the server's network to ban
# addresses (crates/agent/src/firewall.rs).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git nftables openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hinoko-agent /usr/local/bin/hinoko-agent
ENTRYPOINT ["/usr/local/bin/hinoko-agent"]
