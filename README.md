# hinoko
The little fire that watches over any server and its projects at a glance, and lets you hand some of them to AI agents.

## Architecture

```
┌──────────── server A ───────────┐        ┌──────── server B ────────┐
│  hinoko-hub  ◀── WebSocket ──── agent    │  agent ──────────────┐   │
│   │  API + web UI (:8080)       │        └──────────────────────┼───┘
│   └─ Postgres                   │ ◀──────── WebSocket ──────────┘
└─────────────────────────────────┘
```

| Part | Path | Stack |
| --- | --- | --- |
| Hub | `crates/hub` | Rust, Axum, SQLx, Postgres. REST API, live WebSocket, serves the web UI. |
| Agent | `crates/agent` | Rust, sysinfo, tokio-tungstenite. One per server; connects out to the hub. |
| Protocol | `crates/protocol` | Types shared by hub and agent, exported to TypeScript with ts-rs. |
| Web | `web` | React, Vite, TanStack Router and Query, Tailwind. |

Agents open the connection, so monitored servers need no inbound port. Each agent sends a `hello` with its facts, then a metrics sample every 5 s. The hub stores samples for 8 days and pushes them live to the browser.

The UI only shows real data: an unreachable hub shows an error with a retry, and while no agent has registered the overview explains how to add one. Projects and activity are not served by the hub yet and show as coming soon.

## Run with Docker

```sh
cp .env.example .env
docker compose up -d --build db hub
docker compose run --rm hub token create local   # prints the token once
# put it in .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
```

Open http://localhost:8080. The compose file starts Postgres, the hub and an agent for the local machine. Until a token is set the `agent` container keeps retrying and the hub rejects it. On first visit the UI asks you to create the admin account; setup is only possible while no account exists.

### Add another server

Every server has its own token, and the token (not the name the agent reports) identifies the server. On the hub:

```sh
docker compose run --rm hub token create production-02   # the name shown in the UI
```

Then run only the agent on that server with the printed token:

```sh
docker run -d --name hinoko-agent --restart unless-stopped --pid host \
  -e HINOKO_HUB_URL=wss://hinoko.example.com/api/agent \
  -e HINOKO_AGENT_TOKEN=<token> \
  hinoko-agent
```

Manage tokens with the same CLI (`hinoko-hub token ...`):

| Command | Effect |
| --- | --- |
| `token create <server>` | issue the token, shown once; only its SHA-256 is stored |
| `token list` | servers with a token, status and last use |
| `token revoke <server>` | disconnect that agent only, within a few seconds |
| `token rotate <server>` | issue a new token; the old one stops working at once |

Servers that already existed before tokens (matched by name) keep their history: create a token with the same name and give it to their agent. Use `wss://` behind a TLS reverse proxy whenever the hub is reached over the internet.

## Develop

Requirements: Docker (Rust stable and Node 22 only to run the checks below locally).

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

Everything runs in Docker with live reload; no image is rebuilt on code changes:

- `hub` and `agent` run `cargo run` in a Rust image. A change in their crate is synced into the container, which restarts and rebuilds incrementally (about 4 s from save to the agent being back). Cargo's target dir is kept in a volume per service, so only the first start compiles everything.
- The agent reports as server `dev`, with a token rotated at each start.
- A change in `crates/protocol` also regenerates the TypeScript types in `web/src/api/types`.
- `web` runs Vite on http://localhost:5173 with hot module reload; it proxies `/api` to the hub.

A change to `Cargo.lock` or `web/package-lock.json` rebuilds the matching image. Ctrl+C stops the stack; `docker compose up -d --build` goes back to the production images.
Checks:

```sh
cargo clippy --workspace --all-targets
cargo test --workspace          # also regenerates web/src/api/types
npm --prefix web run lint
npm --prefix web run build
```

### Environment

| Variable | Used by | Default |
| --- | --- | --- |
| `DATABASE_URL` | hub | required |
| `HINOKO_AGENT_TOKEN` | agent | required, the server's own token |
| `HINOKO_BIND` | hub | `0.0.0.0:8080` |
| `HINOKO_WEB_DIR` | hub | `web/dist` |
| `HINOKO_SECURE_COOKIE` | hub | `false`; set `true` behind HTTPS so the session cookie is `Secure` |
| `HINOKO_HUB_URL` | agent | required |
| `HINOKO_SERVER_NAME` | agent | informational (the token names the server) |
| `RUST_LOG` | both | `info` |

## Security status

The web UI and `/api/*` require a login (accounts in Postgres, Argon2id password hashes, HTTP-only `SameSite=Strict` session cookie, only the SHA-256 of the session token stored). Over HTTPS, set `HINOKO_SECURE_COOKIE=true`. There is no login rate limiting yet, so put the hub behind a reverse proxy before exposing it to the internet. Agents authenticate with one revocable token per server.
