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

While no agent has registered (or the hub is unreachable), the UI shows demo data and a *Données de démo* badge. Projects, activity and the user name are demo data for now.

## Run with Docker

```sh
cp .env.example .env
docker compose up -d --build db hub
docker compose run --rm hub token create local   # prints the token once
# put it in .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
```

Open http://localhost:8080. The compose file starts Postgres, the hub and an agent for the local machine. Until a token is set the `agent` container keeps retrying and the hub rejects it.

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

Requirements: Rust (stable), Node 22, Docker.

```sh
node scripts/dev.mjs
```

One command, with live reload and no image build:

- Postgres runs in Docker, published on `127.0.0.1:5432` by `docker-compose.dev.yml` (`HINOKO_DEV_DB_PORT` to change it). The compose `hub` and `agent` containers are stopped so the native ones can use port 8080.
- The hub and an agent named `dev` run natively (`cargo run`) and restart a few seconds after a change in their crate; the agent gets a fresh token at each start.
- A change in `crates/protocol` also regenerates the TypeScript types in `web/src/api/types`.
- The UI runs on Vite at http://localhost:5173 with hot module reload; it proxies `/api` to the hub.

Ctrl+C stops everything but Postgres. Docker builds (`docker compose up --build`) are only needed to check the production images.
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
| `HINOKO_HUB_URL` | agent | required |
| `HINOKO_SERVER_NAME` | agent | informational (the token names the server) |
| `RUST_LOG` | both | `info` |

## Security status

This is an early scaffold. The web UI and its API have **no authentication yet**: do not expose the hub port to the internet. Agents authenticate with one revocable token per server.
