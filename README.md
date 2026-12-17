<p align="center">
  <a href="https://pmharquet.github.io/hinoko/"><img src=".github/assets/banner.svg" alt="hinoko" width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/pmharquet/hinoko/releases/latest"><img src="https://img.shields.io/github/v/release/pmharquet/hinoko?style=flat&colorA=0d0b0f&colorB=ff6a1f&label=release" alt="Latest release"></a>
  <a href="https://github.com/pmharquet/hinoko/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/pmharquet/hinoko/ci.yml?branch=dev&style=flat&colorA=0d0b0f&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/pmharquet/hinoko?style=flat&colorA=0d0b0f&colorB=ff6a1f" alt="License"></a>
  <a href="https://pmharquet.github.io/hinoko/"><img src="https://img.shields.io/badge/docs-pmharquet.github.io%2Fhinoko-ff6a1f?style=flat&colorA=0d0b0f" alt="Docs"></a>
</p>

<p align="center">
  <a href="https://pmharquet.github.io/hinoko/"><b>Docs</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="docs/production.md"><b>Production</b></a> ·
  <a href="https://github.com/pmharquet/hinoko/releases"><b>Releases</b></a>
</p>

# hinoko

hinoko is a self-hosted control panel for the apps you run on your own Linux servers. One hub watches every server through a small agent, deploys your projects from git and serves their domains over HTTPS.

![The overview of hinoko: a server's resources, recent activity and projects](.github/assets/overview.png)

## One UI instead of ten tools

A few servers usually take a stack of separate tools, each with its own UI, accounts and updates. hinoko does their job in one place.

![hinoko in the centre, joined to the tools it replaces: Grafana, Prometheus, Netdata, Uptime Kuma, Portainer, Bash scripts, cron jobs, GitHub Copilot, phpMyAdmin, Adminer, Traefik, Nginx Proxy Manager, Keycloak, Authentik, Authelia, Fail2ban, Trivy, WireGuard and SSH](.github/assets/tools.svg)

| Instead of | hinoko gives you |
| --- | --- |
| Grafana, Prometheus, Netdata | Live metrics of every server, with history and a disk forecast |
| Uptime Kuma | Uptime, traffic, response times and certificate checks of every domain |
| Alertmanager | Alerts to a webhook, ntfy, Discord or Telegram |
| Deploy scripts over SSH | Deployments from a branch or a release tag, with their logs |
| Portainer, Dozzle | Containers, their logs and a shell in each one |
| Traefik, Nginx Proxy Manager | A Caddy reverse proxy driven by the projects' domains, with Let's Encrypt |
| Authelia, oauth2-proxy | A sign-in in front of any project's domains |
| Keycloak, Authentik | An OpenID Connect provider for your own apps |
| phpMyAdmin, Adminer | PostgreSQL, MySQL, MariaDB and SQLite browsed read-only, with a SQL editor |
| Cron jobs and backup scripts | Scheduled backups of each project, restored from the UI |
| Fail2ban | Addresses banned on every server's firewall at once |
| Lynis, Trivy by hand | A security checklist and a nightly vulnerability scan per server |
| An open SSH port | A root shell on any server, in the browser |
| wg-easy | A WireGuard tunnel that can hide the hub from the internet |
| GitHub Copilot's cloud agent | Claude Code, Codex, opencode, Aider or Goose in an isolated workspace of each project, on your own servers |

## Why hinoko

- **One place for every server.** Metrics, deployments, domains, alerts and a terminal share one UI.
- **No inbound port.** Agents connect out to the hub. The hub itself can hide behind a WireGuard VPN.
- **Any git host.** Projects follow a branch or release tags, private hosts included.
- **Your machines, your data.** The hub runs on your own server from signed images you can verify.

## Features

### Watch every server

- CPU, memory, disk, network and load, live every 5 seconds, with 8 days of history.
- A disk forecast, the out-of-memory kills and the usage of each project.
- Alerts for offline servers, full disks, domains down, failed deployments and backups, and vulnerabilities.
- Notifications to a webhook, ntfy, Discord or Telegram, with an optional AI analysis of alerts by the model of your choice.

### Deploy from git

- Every folder on your servers is a project, git repository or not.
- Follow a branch, or the newest release tag that matches a pattern. Roll back to an older tag in one click.
- Deployment commands kept in hinoko, prefilled from the project's stack.
- Containers, logs, backups, and the project's databases browsed read-only.

### Serve your domains

- A Caddy reverse proxy on each server, driven by the projects' domains.
- Let's Encrypt certificates, uptime and traffic, redirects, access limits and response headers.
- A hinoko sign-in in front of a project's domains.
- Your own apps sign in with hinoko accounts through OpenID Connect.

### Work from the browser

- A root shell on any server, or a shell in any container. No SSH port to open.
- Administrator and member accounts, with two-factor authentication.
- 7 languages: English, French, German, Spanish, Brazilian Portuguese, Japanese and Simplified Chinese.

### Keep the servers closed

- A security checklist per server: firewall, SSH sign-in, open ports and system updates.
- A map of the attacks, and addresses banned on every server's firewall.
- A vulnerability scanner for each server's packages, its containers' images and its projects' lockfiles.
- One revocable token per server, and an optional tunnel-only mode for the hub.

### Hand work to AI agents

- Claude Code, Codex, opencode, Aider or Goose in a workspace of each project, isolated in its own container.
- Drive the agent from the browser's terminal. Its session keeps running when you close the tab.
- Review the diff, then commit and push its branch, and deploy it like any other.

## How it works

```
  hub machine                              servers B, C, …
┌──────────────────────────────┐         ┌──────────────┐
│ hinoko-hub  (UI + API :8080) │ <─ ws ─ │    agent     │
│   ├─ Postgres                │         └──────────────┘
│   └─ agent (this machine)    │
└──────────────────────────────┘
```

The hub serves the UI and keeps the history in Postgres. Each server runs one agent container, which opens a WebSocket to the hub and does the work on the server. The hub's machine runs an agent too.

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
- The release images are signed and come with their SBOM. See [Verify the images](docs/production.md#verify-the-images).

Expose the hub behind a reverse proxy with HTTPS, or only through the [VPN](docs/vpn.md).

## Contributing

The dev stack runs in Docker with live reload. Start with [Development](docs/development.md).

| Part | Path | Stack |
| --- | --- | --- |
| Hub | `crates/hub` | Rust, Axum, SQLx, Postgres |
| Agent | `crates/agent` | Rust, sysinfo, tokio-tungstenite, git |
| Protocol | `crates/protocol` | Shared types, exported to TypeScript with ts-rs |
| Web | `web` | React, Vite, TanStack Router and Query, Tailwind |

## License

[Apache 2.0](LICENSE)

The logos of other tools come from [Simple Icons](https://simpleicons.org) and [Lucide](https://lucide.dev). They belong to their owners.
