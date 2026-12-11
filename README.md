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
cp .env.example .env   # then set HINOKO_AGENT_TOKEN (openssl rand -hex 32)
docker compose up -d --build
```

Open http://localhost:8080. The compose file starts Postgres, the hub and an agent for the local machine. On first visit the UI asks you to create the admin account; setup is only possible while no account exists.

### Add another server

Run only the agent on it, with the same token:

```sh
docker run -d --name hinoko-agent --restart unless-stopped --pid host \
  -e HINOKO_HUB_URL=wss://hinoko.example.com/api/agent \
  -e HINOKO_AGENT_TOKEN=<token> \
  -e HINOKO_SERVER_NAME=production-02 \
  hinoko-agent
```

`HINOKO_SERVER_NAME` must be unique: the hub identifies servers by name. Use `wss://` behind a TLS reverse proxy whenever the hub is reached over the internet.

## Develop

Requirements: Rust (stable), Node 22, Docker.

```sh
docker compose up -d db                       # Postgres only
export DATABASE_URL=postgres://hinoko:hinoko@localhost:5432/hinoko   # needs the db port published, see below
export HINOKO_AGENT_TOKEN=dev-token-0123456789abcdef
cargo run -p hinoko-hub                       # API on :8080
HINOKO_HUB_URL=ws://localhost:8080/api/agent cargo run -p hinoko-agent
npm --prefix web install && npm --prefix web run dev   # UI on :5173, proxies /api to :8080
```

To reach the compose Postgres from the host, add `ports: ["5432:5432"]` to the `db` service in a `docker-compose.override.yml`.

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
| `HINOKO_AGENT_TOKEN` | hub, agent | required, 16+ characters |
| `HINOKO_BIND` | hub | `0.0.0.0:8080` |
| `HINOKO_WEB_DIR` | hub | `web/dist` |
| `HINOKO_SECURE_COOKIE` | hub | `false`; set `true` behind HTTPS so the session cookie is `Secure` |
| `HINOKO_HUB_URL` | agent | required |
| `HINOKO_SERVER_NAME` | agent | hostname |
| `RUST_LOG` | both | `info` |

## Security status

The web UI and `/api/*` require a login (accounts in Postgres, Argon2id password hashes, HTTP-only `SameSite=Strict` session cookie, only the SHA-256 of the session token stored). Over HTTPS, set `HINOKO_SECURE_COOKIE=true`. There is no login rate limiting yet, so put the hub behind a reverse proxy before exposing it to the internet. Agents share one token; per-server tokens are planned.
