# hinoko

The little fire that watches over your servers and their projects at a glance, and lets you hand some of them to AI agents.

- **Live overview** of every server: CPU, memory, disk, network and uptime, pushed to the browser every 5 seconds, with 8 days of history.
- **Projects**: the folders on your servers, git repositories or not, picked in a file browser or cloned from a URL, with the branch, last commit and uncommitted changes of a repository.
- **Terminal** in the browser: a root shell on any server, through its agent's connection (no SSH port to open).
- **Reverse proxy** on each server, driven by the projects' domains, with Let's Encrypt certificates.
- **Sign-in for your apps**: put a project's domains behind the hinoko sign-in, or let your apps sign in with hinoko accounts (OpenID Connect).
- **Lightweight agents** that connect out to the hub: monitored servers need no inbound port.
- **Private by design**: login required, with optional two-factor authentication, one revocable token per server, and an optional WireGuard VPN that hides the hub, and protected domains, from the internet.
- **Self-hosted** with Docker Compose: one hub, one Postgres, one agent per server.

AI agents are coming next.

## Quick start

```sh
git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"   # the latest release
cp .env.example .env
docker compose up -d db hub
docker compose run --rm hub token create local   # prints the token once
# paste it into .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
```

Open http://localhost:8080 and create the admin account with the setup token from the hub's logs:

```sh
docker compose logs hub | grep setup_token
```

The hub only listens on this machine, on `127.0.0.1:8080`. On a remote server, open an SSH tunnel first: `ssh -L 8080:127.0.0.1:8080 <server>`. To install on a server with HTTPS and connect other machines, follow the [production guide](docs/production.md).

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
| [Production guide](docs/production.md) | install, HTTPS, firewall, servers and projects, reverse proxy and protected domains, two-factor authentication, updates, backups |
| [Configuration](docs/configuration.md) | environment variables, token and VPN commands |
| [VPN mode](docs/vpn.md) | WireGuard tunnel, tunnel-only access and protected domains inside it |
| [Sign in to other apps](docs/oidc.md) | hinoko as an OpenID Connect provider for your apps |
| [Development](docs/development.md) | dev stack with live reload, checks, code layout |

## Security

- The UI and API require a login: Argon2id password hashes, HTTP-only `SameSite=Strict` session cookie, only token hashes stored. With an `https` public URL, the session cookie is also `Secure` and named `__Host-hinoko_session`, so no other subdomain can set it. Accounts can be asked for a one-time code after the password ([two-factor authentication](docs/production.md#two-factor-authentication)).
- The API refuses a request that changes something from a page of another origin, sibling subdomains included.
- Setting up two-factor authentication and changing the username ask for the password, like changing the password.
- Only the operator can create the first account. It needs a one-time setup token from the hub's logs, and the hub's port is published on `127.0.0.1` only. With `HINOKO_PUBLIC_URL` set, the hub closes requests for any other host without an answer.
- Failed sign-ins are limited per address: 10 in 15 minutes. Sign-ins still being checked count too. The hub checks at most 4 passwords at once. A password that waits more than 2 seconds for its turn gets `429`. A burst of sign-ins cannot use up its memory. Expose the hub behind a reverse proxy with HTTPS, or only through the [VPN](docs/vpn.md).
- Each agent authenticates with its own token, revocable at any time.
- The hub's secrets in Postgres are encrypted with a key kept outside the database. They are the two-factor secrets, the keys that sign ID tokens, the WireGuard private key and the tunnel's certificate authority. [Back up the key](docs/production.md#back-up-and-restore) apart from the database dumps.

## License

[Apache 2.0](LICENSE)
