# hinoko

The little fire that watches over your servers and their projects at a glance, and lets you hand some of them to AI agents.

- **Live overview** of every server: CPU, memory, disk, network and uptime, pushed to the browser every 5 seconds, with 8 days of history.
- **Projects**: the git repositories on your servers, picked in a file browser or cloned from a URL, with their branch, last commit and uncommitted changes.
- **Terminal** in the browser: a root shell on any server, through its agent's connection (no SSH port to open).
- **Lightweight agents** that connect out to the hub: monitored servers need no inbound port.
- **Private by design**: login required, one revocable token per server, and an optional WireGuard VPN that hides the hub from the internet.
- **Self-hosted** with Docker Compose: one hub, one Postgres, one agent per server.

AI agents are coming next.

## Quick start

```sh
cp .env.example .env
docker compose up -d --build db hub
docker compose run --rm hub token create local   # prints the token once
# paste it into .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
```

Open http://localhost:8080 and create the admin account. To install on a server with HTTPS and connect other machines, follow the [production guide](docs/production.md).

## Architecture

```
  hub machine                              servers B, C, …
┌──────────────────────────────┐         ┌──────────────┐
│ hinoko-hub  (UI + API :8080) │ ◀─ ws ─ │    agent     │
│   ├─ Postgres                │         └──────────────┘
│   └─ agent (this machine)    │
└──────────────────────────────┘
```

| Part | Stack |
| --- | --- |
| Hub (`crates/hub`) | Rust, Axum, SQLx, Postgres |
| Agent (`crates/agent`) | Rust, sysinfo, tokio-tungstenite, git |
| Protocol (`crates/protocol`) | shared types, exported to TypeScript with ts-rs |
| Web (`web`) | React, Vite, TanStack Router and Query, Tailwind |

## Documentation

| | |
| --- | --- |
| [Production guide](docs/production.md) | install, HTTPS, firewall, adding servers, updates, backups |
| [Configuration](docs/configuration.md) | environment variables, token and VPN commands |
| [VPN mode](docs/vpn.md) | WireGuard tunnel and tunnel-only access |
| [Sign in to other apps](docs/oidc.md) | hinoko as an OpenID Connect provider for your apps |
| [Development](docs/development.md) | dev stack with live reload, checks, code layout |

## Security

- The UI and API require a login: Argon2id password hashes, HTTP-only `SameSite=Strict` session cookie, only token hashes stored.
- Each agent authenticates with its own token, revocable at any time.
- There is no login rate limiting yet: expose the hub only behind a reverse proxy, or through the [VPN](docs/vpn.md).
- Postgres holds every secret the hub needs, including the WireGuard private key: treat backups as secrets.

## License

[Apache 2.0](LICENSE)
