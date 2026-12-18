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
  <a href="docs/production.md#install"><b>Install</b></a> ·
  <a href="https://github.com/pmharquet/hinoko/releases"><b>Releases</b></a>
</p>

# hinoko

hinoko is a self-hosted control panel for the apps you run on your own Linux servers. One hub watches every server through a small agent, deploys your projects from git and serves their domains over HTTPS.

![The overview of hinoko: a server's resources, recent activity and projects](.github/assets/overview.png)

## One UI instead of ten tools

A few servers usually take a stack of separate tools, each with its own UI, accounts and updates. hinoko does their job in one place.

![hinoko in the centre, joined to the tools it replaces: Grafana, Prometheus, Netdata, Uptime Kuma, Portainer, Bash scripts, cron jobs, GitHub Copilot, phpMyAdmin, Adminer, Traefik, Nginx Proxy Manager, Keycloak, Authentik, Authelia, Fail2ban, Trivy, WireGuard and SSH](.github/assets/tools.svg)

## Features

- **Servers.** Live metrics with history and a disk forecast. [Server resources](docs/production.md#server-resources)
- **Projects.** Deployments from a branch or a release tag, with containers, logs, backups and databases. [Projects](docs/production.md#projects)
- **Domains.** A Caddy reverse proxy with Let's Encrypt, uptime and traffic. [Reverse proxy](docs/production.md#reverse-proxy)
- **Sign-in.** A sign-in in front of any domain, and an OpenID Connect provider for your apps. [Sign in to other apps](docs/oidc.md)
- **AI agents.** Claude Code, Codex, opencode, Aider or Goose in an isolated workspace of each project. [AI workspaces](docs/production.md#ai-workspaces)
- **Alerts.** To a webhook, ntfy, Discord or Telegram, with an optional AI analysis. [Alerts](docs/production.md#alerts)
- **Security.** A checklist per server, bans on every firewall and a vulnerability scanner. [Security checklist](docs/production.md#security-checklist)
- **Terminal.** A root shell on any server, or a shell in any container, in the browser. [Terminal](docs/production.md#terminal)
- **No inbound port.** Agents connect out to the hub, which can hide behind a WireGuard tunnel. [VPN mode](docs/vpn.md)

## Getting started

You need a Linux server with Docker and the Compose plugin. [Install hinoko](docs/production.md#install) from the latest release, then [add your other servers](docs/production.md#add-a-server).

## Documentation

Everything else is on the docs site: [pmharquet.github.io/hinoko](https://pmharquet.github.io/hinoko/).

## Contributing

Read the [contributing guide](CONTRIBUTING.md). The dev stack runs in Docker with live reload. Start with [Development](docs/development.md). Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) explains. Never report it in a public issue.

## License

[Apache 2.0](LICENSE)

The logos of other tools come from [Simple Icons](https://simpleicons.org) and [Lucide](https://lucide.dev). They belong to their owners.
