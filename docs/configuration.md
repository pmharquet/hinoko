# Configuration

## Change a setting

The **Set in** column of the [table](#environment-variables) says where each variable goes on the hub's machine. On other servers, the agent takes every variable as an option of its `docker run` command.

### In `.env`

1. Edit `.env` in the hinoko directory. `.env.example` holds the usual settings.
2. Apply it:

   ```sh
   docker compose up -d
   ```

Docker Compose passes a variable of `.env` to a container only when a compose file names it. Every variable marked `.env` in the table is named. An empty value keeps the default.

### On another server

Add the variable as a `-e` option of the agent's `docker run` command, then recreate its container:

```sh
docker rm -f hinoko-agent
docker run -d --name hinoko-agent ... -e HINOKO_BACKUP_DIR=/srv/backups/hinoko ghcr.io/pmharquet/hinoko-agent:vX.Y.Z
```

Use the command of [Add a server](production.md#add-a-server), with the image of the release the hub runs.

## Environment variables

The **Read by** column names what reads the variable:

- **hub** and **agent** are the containers.
- **compose file** is `docker-compose.yml`, which turns the variable into a container setting.
- **Docker Compose** is the `docker compose` command itself.
- **dev** is the development stack and its tests. See [Development](development.md).
- **harness** is the container of an AI workspace, from the `hinoko-harness` image.

The **Set in** column says where to set it on the hub's machine:

- **`.env`**: see [In `.env`](#in-env).
- **fixed**: a compose file sets it. Leave it as it is.
- **workspace**: the agent sets it on an AI workspace's container. Leave it as it is.
- **shell**: the environment of the command that reads it.

| Variable | Read by | Set in | Default | Effect |
| --- | --- | --- | --- | --- |
| `CODEX_AUTH_JSON` | harness | workspace | none | Codex's ChatGPT sign-in, as the content of its `auth.json`. The harness writes it to `~/.codex/auth.json` only when that file doesn't exist, so a sign-in Codex refreshed stays. |
| `COMPOSE_FILE` | Docker Compose | `.env` | `docker-compose.yml`, and `docker-compose.override.yml` when it exists | The compose files every `docker compose` command uses, separated by `:`. VPN mode needs `docker-compose.yml:docker-compose.vpn.yml`. To build from source, add `docker-compose.build.yml` after them. |
| `COMPOSE_PROFILES` | Docker Compose | `.env` | empty | `scanner` starts the [vulnerability scanner](production.md#turn-on-the-scanner) with every `docker compose up`. |
| `DATABASE_URL` | hub | fixed | set by `docker-compose.yml` | The hub's Postgres database. Required. The compose file builds it from `POSTGRES_PASSWORD`. |
| `E2E_PASSWORD` | dev | shell | random in the smoke test | The password of `E2E_USERNAME`. Playwright needs it. |
| `E2E_URL` | dev | shell | `http://localhost:5173` | The UI Playwright opens, such as the [smoke test](development.md#smoke-test)'s hub. |
| `E2E_USERNAME` | dev | shell | `smoke` in the smoke test | The account the smoke test creates. Playwright signs in with it and needs it. |
| `HINOKO_AGENT_DATABASES` | agent | `.env` | `true` | `false` makes the agent refuse every read of its projects' [databases](production.md#databases), even if the hub is compromised. Set it on each agent. |
| `HINOKO_AGENT_TERMINAL` | agent | `.env` | `true` | `false` makes the agent refuse every [terminal](production.md#terminal), on the server and in containers, even if the hub is compromised. Deployment commands and cloning still run commands on the server. Set it on each agent. |
| `HINOKO_AGENT_TOKEN` | agent | `.env` | none | The server's own token. Required. In `.env`, it is the token of the hub machine's agent. See [Tokens](#tokens). |
| `HINOKO_ALLOW_INSECURE_HUB` | agent | `.env` | `false` | `true` lets the agent connect to a public hub over clear-text `ws://`. The token and every request then cross the network unencrypted. Prefer HTTPS. |
| `HINOKO_BACKUP_DIR` | agent | `.env` | `/var/backups/hinoko` | The folder of the server where [project backups](production.md#backups) and the [hub's database dumps](production.md#back-up-and-restore) go. It must be outside every project. |
| `HINOKO_BIND` | hub | `.env` | `0.0.0.0:8080` | The address the hub listens on inside its container. |
| `HINOKO_DEPLOY_CHROOT` | agent | `.env` | `true` | `false` runs what the agent starts on the server, such as deployment commands, terminals and git, in the agent's container instead of a `chroot` into the server's root. The development stack sets it. |
| `HINOKO_DOCKER_SOCKET` | agent | `.env` | `/var/run/docker.sock` of the mounted root, else `/run/docker.sock` | The Docker socket the agent uses for containers and logs, as a path inside the agent's container. |
| `HINOKO_EOL_URL` | hub | `.env` | `https://endoflife.date/api` | A mirror of endoflife.date that serves `<url>/<product>.json`. See [What is downloaded](production.md#what-is-downloaded). |
| `HINOKO_EPSS_URL` | hub | `.env` | FIRST's `epss_scores-current.csv.gz` | A mirror of the EPSS scores file, gzipped or not. |
| `HINOKO_FIREWALL` | agent | `.env` | `true` | `false` leaves the server's firewall alone. [Banned addresses](production.md#banned-addresses) then reach the server, and only its reverse proxy refuses them. |
| `HINOKO_GEOIP` | hub | `.env` | `true` | `true` downloads the [DB-IP Lite](https://db-ip.com) databases once a month. They place the addresses of the [attacks page](production.md#attacks) on the map and in their network. `false` downloads nothing, and the page lists addresses without their place. The development stack sets `false`. |
| `HINOKO_GEOIP_DIR` | hub | `.env` | `/var/lib/hinoko/geoip`, in the `hub` volume | Where the databases are kept, as `dbip-city-lite.mmdb` and `dbip-asn-lite.mmdb`. The hub reads databases copied there by hand when it starts. Every user may write to a folder the hub makes there, so that both hub images can. To mount a host folder in place of the `hub` volume, put it in a folder only root can open, such as `/srv/hinoko` with mode `700`. |
| `HINOKO_GEOIP_URL` | hub | `.env` | `https://download.db-ip.com/free` | A mirror that serves the same file names, such as `dbip-city-lite-2026-12.mmdb.gz`. |
| `HINOKO_GIT_HOST` | harness | workspace | none | The host of the workspace's remote. git gets `HINOKO_GIT_TOKEN` for this host alone, over HTTPS. |
| `HINOKO_GIT_SSH_KEY` | harness | workspace | none | The private deploy key git uses over SSH. It replaces every other key. |
| `HINOKO_GIT_TOKEN` | harness | workspace | none | The token git sends to `HINOKO_GIT_HOST` over HTTPS. Use a token scoped to one repository. |
| `HINOKO_GIT_USERNAME` | harness | workspace | `x-access-token` | The username sent with `HINOKO_GIT_TOKEN`. |
| `HINOKO_HOST_ROOT` | agent | fixed | `/` | Where the server's root is mounted in the agent's container. The compose file and the agent command set `/host`. Projects, containers, the reverse proxy and the security checklist need it. |
| `HINOKO_HUB_PROXY` | dev | shell | `http://127.0.0.1:8080` | Where the Vite dev server sends `/api`, `/oidc` and `/.well-known`. The development stack sets `http://hub:8080`. |
| `HINOKO_HUB_TARGET` | `docker-compose.build.yml` | `.env` | `hub` | `hub-vpn` builds the VPN hub image from source. See [Build from source](production.md#build-from-source). |
| `HINOKO_HUB_URL` | agent | fixed | none | The hub's agent endpoint, such as `wss://hinoko.example.com/api/agent`. Required. The agent accepts `ws://` only towards a private network or the [VPN](vpn.md). |
| `HINOKO_INSTALL_DIR` | agent | `.env` | the folder of the agent's Compose project | The hinoko checkout on the hub's machine, as a path of the server, for the built-in **hinoko** project. Set it when the agent's Compose project is not the checkout. |
| `HINOKO_KEV_URL` | hub | `.env` | CISA's catalog, `known_exploited_vulnerabilities.json` | A mirror of CISA's catalog of [exploited vulnerabilities](production.md#what-is-downloaded). |
| `HINOKO_LOCAL_KEY_FILE` | hub, agent | fixed | `/run/hinoko-local/key` in `docker-compose.yml` | The file in the `local` volume through which the hub recognizes its own agent. Only that agent's install becomes the built-in **hinoko** project. Leave it as it is. |
| `HINOKO_PORT` | compose file | `.env` | `127.0.0.1:8080` | The hub's published port. The default keeps it on this machine, for a reverse proxy or an SSH tunnel. `8080` publishes it on every interface, which `ufw` does not filter. |
| `HINOKO_PROXY_IMAGE` | agent | `.env` | `caddy:2.11.9`, pinned by digest | The Caddy image of the server's [reverse proxy](production.md#reverse-proxy). Set it to use a mirror or another version. |
| `HINOKO_PROXY_LOCAL_CA` | agent | `.env` | `false` | `true` makes the reverse proxy issue its own certificates instead of Let's Encrypt's. No browser trusts them. It is for test stacks without public DNS, such as the [smoke test](development.md#smoke-test). |
| `HINOKO_PUBLIC_URL` | hub | `.env` | empty | The hub's public base URL, such as `https://hinoko.example.com`. [Protected domains](production.md#protected-domains) and [sign in with hinoko](oidc.md) need it. See [Public URL](#public-url). |
| `HINOKO_SCANNER_CPUS` | compose file | `.env` | `1` | The CPUs the [vulnerability scanner](production.md#turn-on-the-scanner) may use. |
| `HINOKO_SCANNER_MEMORY` | compose file | `.env` | `1g` | The memory the vulnerability scanner may use. |
| `HINOKO_SECRET_KEY` | hub | `.env` | empty | The key that encrypts the hub's secrets in the database, as 32 random bytes in base64. `openssl rand -base64 32` makes one. When set, it replaces the key file. See [Back up and restore](production.md#back-up-and-restore). |
| `HINOKO_SECRET_KEY_FILE` | hub | fixed | `/var/lib/hinoko/secret.key` in `docker-compose.yml` | The file that holds the key, in the `hub` volume. The hub makes it on its first start. The hub does not start without a key, or with a key that does not decrypt its secrets. |
| `HINOKO_SECURE_COOKIE` | hub | `.env` | empty | Empty makes the session cookie `Secure` when `HINOKO_PUBLIC_URL` is `https`. `true` or `false` overrides it. A `Secure` cookie is named `__Host-hinoko_session`, else `hinoko_session`. A change signs everyone out once. |
| `HINOKO_SERVER_NAME` | agent | `.env` | `local` in `docker-compose.yml` | The name the agent reports. Only informational. The token names the server. |
| `HINOKO_TERMINAL` | hub | `.env` | `true` | `false` hides the [terminal](production.md#terminal) in the UI and makes the API refuse it. The agents are not told. To close the terminal at the server, set `HINOKO_AGENT_TERMINAL` too. |
| `HINOKO_TEST_CONTAINER` | dev | shell | empty | A running container for the agent's test against a real Docker. |
| `HINOKO_TEST_DATABASES` | dev | shell | empty | Set, the agent's tests of [databases](production.md#databases) start PostgreSQL, MySQL and MariaDB containers through Docker and read them. The CI sets it. |
| `HINOKO_TEST_WORKSPACE_IMAGE` | dev | shell | empty | The image of the workspace harness. Set, the agent's ignored test of [workspaces](production.md#ai-workspaces) runs a workspace on a real Docker with it. Unset, the test prints "skipped" and passes. |
| `HINOKO_TRUST_PROXY` | hub | `.env` | `false` | `true` reads the client's address from the last `X-Forwarded-For` entry, and the host from `X-Forwarded-Host`. Set it only when a reverse proxy is the only way to reach the hub. Otherwise anyone could send those headers. |
| `HINOKO_VPN` | hub | fixed | `false` | Turns on [VPN mode](vpn.md). `docker-compose.vpn.yml` sets it to `true`. |
| `HINOKO_VPN_ADDRESS` | hub | `.env` | `10.73.0.1/24` | The hub's tunnel address and the peers' subnet. Keep it once peers are enrolled. |
| `HINOKO_VPN_ALLOW` | hub | `.env` | `HINOKO_VPN_LOCAL_SUBNET` in `docker-compose.vpn.yml` | More networks let through in VPN-only mode, as CIDRs separated by commas. Keep the bundled agent's network in the list. |
| `HINOKO_VPN_ENDPOINT` | hub | `.env` | empty | The public `host:port` of the WireGuard port, written into the peers' configs. |
| `HINOKO_VPN_LISTEN_PORT` | hub, `docker-compose.vpn.yml` | `.env` | `51820` | The UDP port of the tunnel. Open it on the hub's firewall. |
| `HINOKO_VPN_LOCAL_SUBNET` | `docker-compose.vpn.yml` | `.env` | `10.199.73.0/29` | The network between the hub and its bundled agent. Change it if it collides with another network of the host. |
| `HINOKO_VPN_ONLY` | hub | `.env` | `false` | `true` closes every connection from outside the tunnel without an answer. [Protected domains](vpn.md#protected-domains-in-the-tunnel) then open inside the tunnel only. |
| `HINOKO_WEB_DIR` | hub | `.env` | `/app/web` in the images, else `web/dist` | The folder of the built web UI. |
| `HINOKO_WORKSPACE_DIR` | agent | `.env` | `/var/lib/hinoko/workspaces` | The folder of the server where the agent makes AI workspaces, a clone each. The agent runs no git, deployment or scan in it. Set it on each agent. |
| `HINOKO_WORKSPACE_FIREWALL` | agent | fixed | `true` | `false` runs AI workspaces without the firewall rules that keep them from the cloud's metadata address. With `HINOKO_FIREWALL=false` the agent otherwise refuses them. Only `docker-compose.dev.yml` sets it, for Docker Desktop. |
| `HINOKO_WORKSPACE_IDLE_MINUTES` | hub | `.env` | `120` | The hub stops an AI workspace unused for this many minutes, with no terminal open on it, up to 10,080 (a week). `0` never stops one. See [AI workspace limits](production.md#ai-workspace-limits). |
| `HINOKO_WORKSPACE_IMAGE` | hub | `.env` | `ghcr.io/pmharquet/hinoko-harness:v<hub version>` | The image of the built-in AI agents' workspaces. Set it to a mirror of that image. |
| `HINOKO_WORKSPACE_MAX_ACTIVE` | hub | `.env` | `4` | The most AI workspaces running at once on each server, from `1` to `100`. |
| `POSTGRES_PASSWORD` | compose file | `.env` | `hinoko` | The database password. Set a long random one before the first start. The database is created with it. |
| `RUST_LOG` | hub, agent | `.env` | `info` | The log level, such as `debug`, or a filter per module. |
| `SMOKE_PORT` | dev | shell | `8080` | The smoke test's hub port, on `127.0.0.1`. |

The compose files also set variables of the Postgres and Trivy images. Leave them as they are.

### Public URL

Set `HINOKO_PUBLIC_URL` to the address browsers and apps use to reach the hub: a scheme, a host and an optional port, with no path or trailing slash.

- Visitors of [protected domains](production.md#protected-domains) sign in there. In VPN-only mode they sign in on the hub's tunnel address instead.
- Other apps [sign in with hinoko](oidc.md) through it. It is their issuer.
- An `https` URL makes the session cookie `Secure`.

Once it is set, the hub answers only requests for this URL's host, whatever the port. These hosts work too:

- loopback addresses and `localhost`;
- names without a dot, such as the Compose service `hub`;
- the hub's tunnel address, in VPN mode.

The hub reads the host from `Host`, or from `X-Forwarded-Host` with `HINOKO_TRUST_PROXY=true`. It closes any other request without an answer. This blocks DNS rebinding.

## Command line

Run the hub's commands through Compose:

```sh
docker compose run --rm hub <command>
```

In VPN mode, set `COMPOSE_FILE` in `.env` first, or add `-f docker-compose.yml -f docker-compose.vpn.yml`.

### Tokens

Each server has its own token. The token identifies the server, not the name its agent reports. The **Servers** page issues, renews and removes tokens too.

| Command | Effect |
| --- | --- |
| `token create <server>` | Issues the server's token and prints it once. The hub keeps only its SHA-256. |
| `token list` | Lists the servers with a token, its status and its last use. |
| `token revoke <server>` | Disconnects that server's agent within a few seconds. |
| `token rotate <server>` | Issues a new token. The old one stops working at once. |

In VPN mode, `create` and `rotate` also print the server's WireGuard config, and `revoke` removes its peer. `--no-vpn` issues no peer. The bundled local agent uses it.

A server added before tokens existed keeps its history. Create a token with the same name and give it to its agent.

### Accounts

The hub writes a one-time setup token to its logs when it starts without any account. Create the first account in the UI with it:

```sh
docker compose logs hub | grep setup_token
```

The token works once. Each restart of the hub makes a new one.

| Command | Effect |
| --- | --- |
| `user reset-2fa <username>` | Turns off that account's [two-factor authentication](production.md#two-factor-authentication), with its secret, recovery codes and pending sign-ins. The account signs in with its password alone and can set it up again. |

Use it when nobody can sign in. While an administrator can, **Settings › Accounts** does the same with **Reset 2FA** and that administrator's password. The activity journal records the reset.

### VPN

| Command | Effect |
| --- | --- |
| `vpn peer add <name>` | Adds a device and prints its WireGuard config once, alone on the standard output. |
| `vpn peer remove <name>` | Removes a device. Its tunnel stops within seconds. |
| `vpn peer list` | Lists every peer with its address, servers included. |
| `vpn ca` | Prints the root certificate devices trust to open [protected domains inside the tunnel](vpn.md#certificates), alone on the standard output. |
