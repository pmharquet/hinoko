# hinoko

hinoko is a self-hosted control panel for developers who run their apps on their own Linux servers. One hub watches every server through a small agent, deploys the projects from git and serves their domains over HTTPS.

## Features

- **Servers**: CPU, memory, disk, network and load of every server, live every 5 seconds, with 8 days of history. A disk forecast, the out-of-memory kills and the usage of each project.
- **Projects**: the folders on your servers, git repositories or not. A branch or the releases to follow, deployment commands, containers, logs, backups, and their databases browsed read-only.
- **Domains**: a Caddy reverse proxy on each server, driven by the projects' domains, with Let's Encrypt certificates. Uptime and traffic, redirects, access limits and response headers.
- **Sign-in for your apps**: a hinoko sign-in in front of a project's domains, or your apps signing in with hinoko accounts through OpenID Connect.
- **Terminal**: a root shell on any server, or a shell in any container, in the browser. No SSH port to open.
- **Alerts**: offline servers, full disks, domains down, failed deployments and backups, vulnerabilities. Sent to a webhook, ntfy, Discord or Telegram.
- **Security**: a checklist per server, addresses banned on every server's firewall, and a vulnerability scanner.
- **Access**: administrator and member accounts, two-factor authentication, one revocable token per server, and an optional WireGuard VPN that hides the hub from the internet.
- **Agents** connect out to the hub. A monitored server needs no inbound port.
- **7 languages**: English, French, German, Spanish, Brazilian Portuguese, Japanese and Simplified Chinese.

AI agents that work on your projects come next.

## Quick start

You need a Linux machine with Docker and the Compose plugin.

1. Get the latest release:

   ```sh
   git clone https://github.com/pmharquet/hinoko.git
   cd hinoko
   git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"
   cp .env.example .env
   ```

2. Start the database and the hub, then issue the token of this machine's agent. The token is shown once.

   ```sh
   docker compose up -d db hub
   docker compose run --rm hub token create local
   ```

3. Paste the token into `.env` as `HINOKO_AGENT_TOKEN`, then start the agent:

   ```sh
   docker compose up -d
   ```

4. Read the setup token in the hub's logs:

   ```sh
   docker compose logs hub | grep setup_token
   ```

5. Open http://localhost:8080 and create the administrator account with the setup token.

The hub listens on `127.0.0.1:8080` only. On a remote machine, open an SSH tunnel first:

```sh
ssh -L 8080:127.0.0.1:8080 <server>
```

To serve hinoko over HTTPS and connect other servers, follow [Running hinoko in production](docs/production.md).

## Documentation

The same pages, with search, are on the docs site: [pmharquet.github.io/hinoko](https://pmharquet.github.io/hinoko/).

| Page | Covers |
| --- | --- |
| [Running hinoko in production](docs/production.md) | Install, HTTPS, firewall, servers, updates, backups, projects, domains and reverse proxy, alerts, security, accounts, troubleshooting |
| [Configuration](docs/configuration.md) | Every environment variable, and the hub's command line |
| [VPN mode](docs/vpn.md) | The WireGuard tunnel, tunnel-only access, and protected domains inside the tunnel |
| [Sign in to other apps](docs/oidc.md) | hinoko as the OpenID Connect provider of your apps |
| [Development](docs/development.md) | The dev stack with live reload, the checks, the releases, the code layout |

## Architecture

```
  hub machine                              servers B, C, …
┌──────────────────────────────┐         ┌──────────────┐
│ hinoko-hub  (UI + API :8080) │ <─ ws ─ │    agent     │
│   ├─ Postgres                │         └──────────────┘
│   └─ agent (this machine)    │
└──────────────────────────────┘
```

| Part | Path | Stack |
| --- | --- | --- |
| Hub | `crates/hub` | Rust, Axum, SQLx, Postgres |
| Agent | `crates/agent` | Rust, sysinfo, tokio-tungstenite, git |
| Protocol | `crates/protocol` | Shared types, exported to TypeScript with ts-rs |
| Web | `web` | React, Vite, TanStack Router and Query, Tailwind |

## Security

- The UI and the API need a sign-in. Passwords are hashed with Argon2id. The session cookie is HTTP-only and `SameSite=Strict`. The hub stores only the hashes of its tokens.
- With an `https` public URL, the session cookie is also `Secure` and named `__Host-hinoko_session`. No other subdomain can set it.
- An account can ask for a one-time code after the password. See [Two-factor authentication](docs/production.md#two-factor-authentication).
- The API refuses a change sent from a page of another origin, sibling subdomains included.
- Changing the password or the username, and setting up two-factor authentication, ask for the password.
- Only the operator can create the first account. It needs a one-time setup token from the hub's logs. The hub's port is published on `127.0.0.1` only.
- With `HINOKO_PUBLIC_URL` set, the hub closes requests for any other host without an answer.
- Failed sign-ins are limited to 10 per address in 15 minutes. Sign-ins still being checked count too.
- The hub checks at most 4 passwords at once. A password that waits more than 2 seconds for its turn gets `429`. A burst of sign-ins cannot use up the hub's memory.
- Each agent authenticates with its own token. You can revoke it at any time.
- The hub encrypts its secrets in Postgres with a key kept outside the database. They are the two-factor secrets, the keys that sign ID tokens, the WireGuard private key, the tunnel's certificate authority and the credentials of the notification channels. [Back up the key](docs/production.md#back-up-and-restore) apart from the database dumps.

Expose the hub behind a reverse proxy with HTTPS, or only through the [VPN](docs/vpn.md).

## License

[Apache 2.0](LICENSE)
