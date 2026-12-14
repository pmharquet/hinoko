# Configuration

## Environment variables

Set them in `.env` (see `.env.example`); Docker Compose passes them to the containers.

| Variable | Used by | Default |
| --- | --- | --- |
| `DATABASE_URL` | hub | required (set by the compose file) |
| `POSTGRES_PASSWORD` | compose | `hinoko`; set a strong one before the first start |
| `HINOKO_PORT` | compose | `127.0.0.1:8080`, the hub's published port. Only this machine reaches it, through a reverse proxy or an SSH tunnel. `8080` publishes it on every interface, which `ufw` does not filter |
| `HINOKO_BIND` | hub | `0.0.0.0:8080` |
| `HINOKO_WEB_DIR` | hub | `web/dist` |
| `HINOKO_SECURE_COOKIE` | hub | empty, which makes the session cookie `Secure` when `HINOKO_PUBLIC_URL` is `https`. `true` or `false` overrides it. A `Secure` session cookie is named `__Host-hinoko_session`, else `hinoko_session` |
| `HINOKO_TRUST_PROXY` | hub | `false`; `true` when a reverse proxy is the only way to reach the hub: the client address (used to limit failed sign-ins) is then the last `X-Forwarded-For` entry. Never with a hub reachable directly, where anyone could send that header |
| `HINOKO_SECRET_KEY` | hub | empty. The key the hub encrypts its secrets with in the database, as 32 random bytes in base64. `openssl rand -base64 32` makes one. When set, it replaces the key file. To restore a dump on another machine, set it to the key of the hub the dump comes from. See [Back up and restore](production.md#back-up-and-restore) |
| `HINOKO_SECRET_KEY_FILE` | hub | `/var/lib/hinoko/secret.key` in the compose file, in the `hub` volume. The file that keeps that key. The hub makes it on first start, while the database has nothing encrypted. The hub does not start without a key, or with a key that does not decrypt its secrets |
| `HINOKO_PUBLIC_URL` | hub | none; the hub's public base URL, as browsers and apps reach it: `https://hinoko.example.com` (scheme, host and optional port, no path or trailing slash). Visitors of [protected domains](production.md#protected-domains) sign in there (in VPN-only mode, on the hub's tunnel address instead), and other apps [sign in with hinoko](oidc.md) through it: without it, neither can be turned on. Once set, the hub answers only requests for this URL's host, whatever the port. Loopback addresses, `localhost`, names without a dot such as the Compose service `hub` and, in VPN mode, the tunnel address work too. The hub reads the host from `Host`, or from `X-Forwarded-Host` with `HINOKO_TRUST_PROXY`. It closes other requests without an answer, against DNS rebinding. An `https` URL also makes the session cookie `Secure` |
| `HINOKO_HUB_URL` | agent | required, e.g. `wss://hinoko.example.com/api/agent`. The agent accepts a clear-text `ws://` URL only towards a private network or the [VPN](vpn.md), and refuses it for a public address |
| `HINOKO_ALLOW_INSECURE_HUB` | agent | `false`. `true` accepts `ws://` to a public hub. The token and every request then cross the network in clear, so prefer HTTPS |
| `HINOKO_AGENT_TOKEN` | agent | required, the server's own token |
| `HINOKO_SERVER_NAME` | agent | informational (the token names the server) |
| `HINOKO_HOST_ROOT` | agent | `/`; where the server's root is mounted in the agent's container (`/host` in the compose files), for projects and the file browser |
| `HINOKO_BACKUP_DIR` | agent | `/var/backups/hinoko`; the folder of the server, outside every project, where [project backups](production.md#backups) are written |
| `HINOKO_DOCKER_SOCKET` | agent | the Docker socket of the mounted root (`/var/run/docker.sock`, else `/run/docker.sock`); the path of another one, for containers and logs |
| `HINOKO_PROXY_IMAGE` | agent | `caddy:2.11.9`, pinned by digest; the Caddy image of the server's [reverse proxy](production.md#reverse-proxy) (a mirror, another version) |
| `HINOKO_PROXY_LOCAL_CA` | agent | `false`; `true` makes the reverse proxy's own certificate authority issue its certificates instead of Let's Encrypt. No browser trusts them. It is for test stacks without public DNS, such as the [smoke test](development.md#smoke-test) |
| `HINOKO_GEOIP` | hub | `true`: the hub downloads the [DB-IP Lite](https://db-ip.com) databases once a month, to place the addresses of the [attacks page](production.md#attacks) on a map and in their network. `false`: no download, and the page lists addresses without their place. `false` in the development stack |
| `HINOKO_GEOIP_DIR` | hub | `/var/lib/hinoko/geoip`, in the `hub` volume: where the databases are kept, as `dbip-city-lite.mmdb` and `dbip-asn-lite.mmdb`. Databases copied there by hand are read at start. Every user may write to a folder the hub makes there, so that both hub images can. To mount a host folder in place of the `hub` volume, put it in a folder only root can open, such as `/srv/hinoko` with mode `700` |
| `HINOKO_GEOIP_URL` | hub | `https://download.db-ip.com/free`; a mirror serving the same file names, such as `dbip-city-lite-2026-12.mmdb.gz` |
| `RUST_LOG` | hub, agent | `info` |

VPN mode ([details](vpn.md)):

| Variable | Used by | Default |
| --- | --- | --- |
| `HINOKO_VPN` | hub | `false`; set to `true` by `docker-compose.vpn.yml` |
| `HINOKO_VPN_ENDPOINT` | hub CLI | public `host:port` written into peer configs |
| `HINOKO_VPN_LISTEN_PORT` | hub | `51820` (UDP) |
| `HINOKO_VPN_ADDRESS` | hub | `10.73.0.1/24`, the hub's tunnel address and the peers' subnet |
| `HINOKO_VPN_ONLY` | hub | `false`; `true` closes connections from outside the tunnel without answering, and opens [protected domains](vpn.md#protected-domains-in-the-tunnel) inside it alone |
| `HINOKO_VPN_ALLOW` | hub | extra CIDRs let through in VPN-only mode, comma-separated |
| `HINOKO_HUB_TARGET` | `docker-compose.build.yml` | `hub`; `hub-vpn` to build the VPN hub from source (see [Build from source](production.md#build-from-source)) |
| `HINOKO_VPN_LOCAL_SUBNET` | `docker-compose.vpn.yml` | `10.199.73.0/29`, network between the hub and the bundled agent |

## Command line

Run the hub's commands through Compose: `docker compose run --rm hub <command>`.

### Tokens

Each server has its own token, and the token, not the name the agent reports, identifies the server.

The **Servers** page of the UI issues, renews and removes tokens too; these commands are for a shell on the hub's machine.

| Command | Effect |
| --- | --- |
| `token create <server>` | issue the token, shown once; only its SHA-256 is stored |
| `token list` | servers with a token, status and last use |
| `token revoke <server>` | disconnect that agent within a few seconds |
| `token rotate <server>` | issue a new token; the old one stops working at once |

In VPN mode, `create` and `rotate` also print the server's WireGuard config, and `revoke` removes its peer; `--no-vpn` skips the tunnel (used for the bundled local agent).

A server that existed before tokens keeps its history: create a token with the same name and give it to its agent.

### Accounts

The first account is created in the UI with a one-time setup token. The hub writes it to its logs when it starts without any account:

```sh
docker compose logs hub | grep setup_token
```

The token works once. Each restart of the hub makes a new one.

| Command | Effect |
| --- | --- |
| `user reset-2fa <username>` | turn off that account's [two-factor authentication](production.md#two-factor-authentication) (secret, recovery codes and pending sign-ins); it signs in with its password alone and can set it up again |

For when nobody can sign in. As long as one account can, the **Settings** page does the same (**Reset 2FA**, with your own password). The reset is recorded in the activity journal.

### VPN

| Command | Effect |
| --- | --- |
| `vpn peer add <name>` | add a device, print its WireGuard config once (alone on stdout) |
| `vpn peer remove <name>` | remove a device; its tunnel stops within seconds |
| `vpn peer list` | every peer, servers included, with its address |
| `vpn ca` | print the root certificate devices trust to open [protected domains inside the tunnel](vpn.md#certificates) (alone on stdout) |
