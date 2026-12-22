# syntax=docker/dockerfile:1
# Targets: `hub` (API + web UI) and `agent` (metrics collector);
# `hub-vpn` (hub + WireGuard tools) for docker-compose.vpn.yml;
# `harness`, the container of AI workspaces, which the agent runs;
# `rust-dev`, `web-dev` and `docs-dev` for docker-compose.dev.yml.
# Base images are pinned by digest, which Dependabot moves weekly
# (.github/dependabot.yml): a build always starts from the same images.

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS chef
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
FROM rust:1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS rust-dev
# git for the agent's projects (see the `agent` target); procps (top, ps) for
# its terminals, which run in this container on the development stack.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS web-dev
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./

# The docs site (site/), which reads README.md and docs/ from the folder above.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS docs-dev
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
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS hub-vpn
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
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS agent
# nftables: the agent runs this image's `nft` on the server's network to ban
# addresses (crates/agent/src/firewall.rs).
# openssh-client: from Debian's backports, as in the `harness` target. The one
# of trixie keeps flaws a git server can trigger (CVE-2026-60002).
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git nftables \
        openssh-client/trixie-backports \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/hinoko-agent /usr/local/bin/hinoko-agent
ENTRYPOINT ["/usr/local/bin/hinoko-agent"]

# The harness of AI workspaces: the container an AI agent works in, on a clone
# of a project, driven from hinoko's terminal. It runs as `hinoko` (uid
# 60317, above the users of a server and below systemd's dynamic ones), which
# owns the clone. The entrypoint starts tmux, whose sessions outlive their
# terminal. Every CLI is pinned (harness/package-lock.json,
# harness/requirements.txt, the versions and checksums below) and none
# updates itself: a new version comes with a new image.
FROM node:22-trixie-slim@sha256:45721e27b64d8e502e2f73c1662ecc4ec1e21da6c750402cbff7b508b4e42298 AS harness-node

FROM python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS harness
ARG TARGETARCH
# GitHub's CLI, and Goose, from their releases, checked against the digests
# GitHub lists for them.
ARG GH_VERSION=2.108.0
ARG GH_SHA256_AMD64=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
ARG GH_SHA256_ARM64=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02
ARG GOOSE_VERSION=1.63.0
ARG GOOSE_SHA256_AMD64=0d05907fc27413e74c9b1cde6d53a3756aeffac6f2ceca17eb161e7030a4ea6e
ARG GOOSE_SHA256_ARM64=d60d2370e79d35cc60232c83f35f30a6e80798a9ba19a9f9f64f4c231225464c
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends bzip2 ca-certificates curl docker-cli git jq less \
        nano openssh-client/trixie-backports procps ripgrep tmux unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) gh_sha="$GH_SHA256_AMD64"; goose_arch=x86_64; goose_sha="$GOOSE_SHA256_AMD64" ;; \
        arm64) gh_sha="$GH_SHA256_ARM64"; goose_arch=aarch64; goose_sha="$GOOSE_SHA256_ARM64" ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSLo gh.tar.gz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    echo "$gh_sha  gh.tar.gz" | sha256sum -c -; \
    tar -xzf gh.tar.gz; \
    install -m 0755 "gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh" /usr/local/bin/gh; \
    curl -fsSLo goose.tar.bz2 "https://github.com/block/goose/releases/download/v${GOOSE_VERSION}/goose-${goose_arch}-unknown-linux-gnu.tar.bz2"; \
    echo "$goose_sha  goose.tar.bz2" | sha256sum -c -; \
    mkdir goose; \
    tar -xjf goose.tar.bz2 -C goose; \
    install -m 0755 "$(find goose -type f -name goose | head -n 1)" /usr/local/bin/goose; \
    rm -rf /tmp/*
# Node, for the CLIs published on npm.
COPY --from=harness-node /usr/local/bin/node /usr/local/bin/node
COPY --from=harness-node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version
COPY harness/package.json harness/package-lock.json /opt/hinoko/cli/
# npm installs the musl builds next to the glibc ones. opencode copies the
# build it picks into its own folder, the one for the builder's CPU: on
# amd64 it gets the baseline one instead, which runs on CPUs without AVX2.
RUN cd /opt/hinoko/cli \
    && npm ci --omit=dev --no-audit --no-fund \
    && npm cache clean --force \
    && if [ "$TARGETARCH" = amd64 ]; then \
        cp node_modules/opencode-linux-x64-baseline/bin/opencode node_modules/opencode-ai/bin/opencode.exe.new \
        && mv -f node_modules/opencode-ai/bin/opencode.exe.new node_modules/opencode-ai/bin/opencode.exe; \
    fi \
    && rm -rf node_modules/opencode-linux-* node_modules/@anthropic-ai/claude-code-linux-*-musl \
    && opencode_version="$(node_modules/opencode-ai/bin/opencode.exe --version)" \
    && echo "opencode $opencode_version" \
    && for bin in claude codex opencode; do ln -s "/opt/hinoko/cli/node_modules/.bin/$bin" "/usr/local/bin/$bin"; done
# Aider, in a virtual environment of its own, every package checked against
# its hash. aider.patch lets it run with the patched litellm of
# harness/overrides.txt: the build fails when it no longer applies.
COPY harness/requirements.txt harness/aider.patch /opt/hinoko/aider/
RUN python -m venv /opt/hinoko/aider \
    && /opt/hinoko/aider/bin/pip install --no-cache-dir --require-hashes --no-deps -r /opt/hinoko/aider/requirements.txt \
    && git -C /opt/hinoko/aider/lib/python3.12/site-packages apply --verbose /opt/hinoko/aider/aider.patch \
    && ln -s /opt/hinoko/aider/bin/aider /usr/local/bin/aider
COPY harness/gitconfig /etc/gitconfig
COPY harness/tmux.conf /etc/tmux.conf
COPY --chmod=0755 harness/git-credential harness/git-ssh /usr/local/libexec/hinoko/
COPY --chmod=0755 harness/entrypoint.sh /usr/local/bin/hinoko-harness
# The user, and the folders it writes before a workspace's own are mounted
# over some of them. No program keeps a setuid or setgid bit (su, mount,
# ssh-keysign…): the user can't become root or another user, even in a
# container started without `no-new-privileges`.
RUN groupadd --gid 60317 hinoko \
    && useradd --uid 60317 --gid 60317 --create-home --home-dir /home/hinoko --shell /bin/bash hinoko \
    && install -d -o hinoko -g hinoko -m 0700 /workspace \
        /home/hinoko/.cache /home/hinoko/.config /home/hinoko/.local /home/hinoko/.local/share \
        /home/hinoko/.local/state \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} +
# Self-updates and update notices off, for every CLI that has them.
ENV HOME=/home/hinoko \
    LANG=C.UTF-8 \
    EDITOR=nano \
    CLAUDE_CONFIG_DIR=/home/hinoko/.claude \
    DISABLE_AUTOUPDATER=1 \
    OPENCODE_DISABLE_AUTOUPDATE=true \
    AIDER_CHECK_UPDATE=false \
    GOOSE_DISABLE_KEYRING=1 \
    GH_NO_UPDATE_NOTIFIER=1 \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    PIP_DISABLE_PIP_VERSION_CHECK=1
USER 60317:60317
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/hinoko-harness"]
