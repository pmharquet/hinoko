# Running hinoko in production

This guide installs hinoko on a Linux server, such as a VPS, and puts it behind HTTPS. It then covers the other servers, updates, backups and each part of the UI. [Configuration](configuration.md) lists every setting.

| Task | Sections |
| --- | --- |
| Set up | [Requirements](#requirements), [Install](#install), [HTTPS with a reverse proxy](#https-with-a-reverse-proxy), [Firewall](#firewall), [Add a server](#add-a-server), [VPN mode](#vpn-mode) |
| Keep it running | [Update](#update), [Verify the images](#verify-the-images), [Build from source](#build-from-source), [Back up and restore](#back-up-and-restore) |
| Manage access | [Accounts](#accounts), [Two-factor authentication](#two-factor-authentication), [Hub security](#hub-security), [Terminal](#terminal) |
| Watch servers and projects | [Server resources](#server-resources), [Projects](#projects), [Network and domains](#network-and-domains), [Reverse proxy](#reverse-proxy), [Alerts](#alerts), [AI analysis](#ai-analysis) |
| Secure the servers | [Security checklist](#security-checklist), [Attacks](#attacks), [Banned addresses](#banned-addresses), [Vulnerabilities](#vulnerabilities) |
| Fix a problem | [Troubleshooting](#troubleshooting) |

## How it fits together

- The hub's machine runs three containers with Docker Compose: Postgres, the hub and an agent that watches this machine. They restart on their own after a crash or a reboot.
- The hub serves the web UI, the API and the agent endpoint on port `8080`.
- Every other server runs only the agent container. The agent opens a WebSocket connection to the hub, so a monitored server needs no inbound port.
- The hub keeps 8 days of metrics.
- At start, the hub waits up to a minute for Postgres to answer. A wrong password or an unknown database stops it at once.
- The hub applies its database migrations at start. An update is a pull of the new images and a restart.

Pick one way to expose the hub:

| Mode | Open ports | How |
| --- | --- | --- |
| Public HTTPS | `80/tcp`, `443/tcp` | The UI and the agents reach the hub through a TLS reverse proxy. See [HTTPS with a reverse proxy](#https-with-a-reverse-proxy). |
| VPN only | One UDP port | The hub is reachable only through its WireGuard tunnel. See [VPN mode](#vpn-mode). |

## Requirements

- A Linux server with Docker Engine and the Compose plugin. `docker compose version` checks it.
- For public HTTPS, a domain name that points to the server, such as `hinoko.example.com`.
- For VPN mode, a kernel with WireGuard: 5.6 or later, like current distributions.

Nothing is compiled on the server. It pulls the release's images, for amd64 and arm64, from GitHub's container registry. [Verify the images](#verify-the-images) shows how to check their signature. To build them from source instead, see [Build from source](#build-from-source).

## Install

1. Get the latest stable release, tagged `vX.Y.Z`. The repository's Releases page lists them.

   ```sh
   git clone https://github.com/pmharquet/hinoko.git
   cd hinoko
   git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"
   cp .env.example .env
   ```

2. Edit `.env`:

   | Setting | Value in production |
   | --- | --- |
   | `POSTGRES_PASSWORD` | A long random password, such as the output of `openssl rand -hex 24`. Set it before the first start. The database is created with it. |
   | `HINOKO_PUBLIC_URL` | The hub's public address, such as `https://hinoko.example.com`. See below. |
   | `HINOKO_TRUST_PROXY` | `true` behind the reverse proxy, so failed sign-ins are limited per visitor rather than all counted as the proxy's. Leave it `false` for VPN only. |
   | `HINOKO_PORT` | `127.0.0.1:8080`, the default. Only the reverse proxy on this machine reaches the hub. |
   | `HINOKO_SECURE_COOKIE` | Leave it empty. The session cookie is then sent over TLS only, once `HINOKO_PUBLIC_URL` is `https`. |
   | `HINOKO_SECRET_KEY` | Leave it empty. The hub makes its secret key in its `hub` volume on first start. [Keep a copy of it](#back-up-and-restore). |
   | `HINOKO_SERVER_NAME` | A name for this machine's agent. It is only informational. |

3. Start the database and the hub, then issue the token of this machine's agent. The token is shown once.

   ```sh
   docker compose up -d db hub
   docker compose run --rm hub token create local
   ```

4. Put the token in `.env` as `HINOKO_AGENT_TOKEN`, then start everything:

   ```sh
   docker compose up -d
   docker compose ps   # db, hub and agent: running
   ```

5. Put the hub behind [HTTPS](#https-with-a-reverse-proxy), or set up [VPN mode](#vpn-mode).

With `HINOKO_PUBLIC_URL` set:

- The hub closes requests for any other host without an answer. Loopback, Compose service names such as `hub` and, in VPN mode, its tunnel address still work. See [Public URL](configuration.md#public-url).
- The session cookie becomes `Secure` and is named `__Host-hinoko_session`. No other subdomain can set it. The change signs everyone out once.
- Visitors of [protected domains](#protected-domains) sign in there.
- Apps that [sign in with hinoko](oidc.md) use it as their issuer.

## HTTPS with a reverse proxy

Any reverse proxy that forwards WebSockets works. [Caddy](https://caddyserver.com/docs/install) gets and renews the certificate on its own.

1. Install Caddy, then write its whole configuration in `/etc/caddy/Caddyfile`:

   ```
   hinoko.example.com {
   	reverse_proxy 127.0.0.1:8080
   }
   ```

2. Reload Caddy:

   ```sh
   systemctl reload caddy
   ```

3. Read the setup token in the hub's logs:

   ```sh
   docker compose logs hub | grep setup_token
   ```

4. Open `https://hinoko.example.com` and create the administrator account with the setup token.

The setup token works once, and only while no account exists. Each restart of the hub makes a new one.

Another proxy must do what Caddy does:

- Send the visitor's address in `X-Forwarded-For`. The hub reads it with `HINOKO_TRUST_PROXY=true`. After 10 failed sign-ins in 15 minutes, an address gets `429 Too Many Requests` until the window ends.
- Keep the `Host` the visitor asked for, such as `proxy_set_header Host $host` with nginx, or send it as `X-Forwarded-Host`. Otherwise the hub closes the requests.

The hub adds security headers to every response:

| Header | Effect |
| --- | --- |
| `Content-Security-Policy` | Allows only the hub's own scripts. `frame-ancestors 'none'` keeps the hub out of frames, so a page of an app on a sibling subdomain cannot embed it. |
| `X-Frame-Options: DENY` | Keeps the hub out of frames in old browsers. |
| `X-Content-Type-Options: nosniff` | Stops browsers from guessing a content type. |
| `Referrer-Policy: no-referrer` | Sends no referrer. |
| `Strict-Transport-Security` | Sent for one year, without subdomains, when `HINOKO_PUBLIC_URL` starts with `https://`. A hub reached over plain HTTP never pins a browser to HTTPS. |

Once hinoko runs, its own [reverse proxy](#reverse-proxy) can take over from this Caddy. See [The hub behind its own proxy](#the-hub-behind-its-own-proxy).

## Firewall

Open only what the chosen setup needs, with `ufw` for instance:

| Port | When |
| --- | --- |
| `22/tcp` | SSH, to administer the server. |
| `80/tcp`, `443/tcp` | Public HTTPS, on the hub's machine and on every server that runs the [reverse proxy](#reverse-proxy). Caddy gets the certificates on port `80`. |
| `51820/udp` | VPN mode, or the port set in `HINOKO_VPN_LISTEN_PORT`. |

[Firewall check](#firewall-check) shows the `ufw` commands.

Never open `8080`. With `HINOKO_PORT=127.0.0.1:8080`, the default, the hub listens on the machine itself only. Docker publishes ports through its own iptables rules, which `ufw` does not filter. Binding the port to `127.0.0.1` is what keeps it private.

An `.env` copied from hinoko 0.3.0 or older holds `HINOKO_PORT=8080`, which publishes the port on every interface. Change it to `127.0.0.1:8080`. The [Hub port](#hub-port) check catches it.

## Add a server

1. On the **Servers** page, choose **Add a server** and enter the name shown in the UI.
2. Copy the server's token. It is shown once, with the commands to run on the server. In VPN mode, the server's WireGuard config comes with it.
3. On the server, run the agent image of the release the hub runs. The UI fills in the tag and the token. Docker is enough, with no clone:

   ```sh
   docker run -d --name hinoko-agent --restart unless-stopped --pid host \
     -v /:/host -e HINOKO_HOST_ROOT=/host \
     -e HINOKO_HUB_URL=wss://hinoko.example.com/api/agent \
     -e HINOKO_AGENT_TOKEN=<token> \
     ghcr.io/pmharquet/hinoko-agent:vX.Y.Z
   ```

4. Wait for the server to appear in the UI, within seconds.

- Use `wss://` and your domain with public HTTPS. An agent refuses a clear-text `ws://` URL to a public address, so the UI gives no command until the hub is served over HTTPS.
- `-v /:/host` gives the agent the server's files, for [projects](#projects), containers and the reverse proxy. Leave it and `HINOKO_HOST_ROOT` out on a server that should only be monitored.
- A server whose agent has not connected yet stays listed as waiting. Issue a new token or cancel it from there.

The command line does the same on the hub's machine:

```sh
docker compose run --rm hub token create web-02
```

### Manage a server

The **…** menu of a server's page:

| Action | Effect |
| --- | --- |
| **Rename** | Changes the name in hinoko. Nothing changes on the server. |
| **Replace token** | Cuts the agent off until it restarts with the new token. |
| **Remove** | Removes the server from hinoko with its metrics and projects, and disconnects its agent. Its [AI workspaces](#remove-or-delete-a-workspace) are deleted with their files. Nothing else changes on the server. Run `docker rm -f hinoko-agent` there to stop the agent. |

From a shell, `token list`, `token revoke <server>` and `token rotate <server>` do the same. See [Tokens](configuration.md#tokens).

Renewing or removing `local` cuts off the agent of the hub's machine until `HINOKO_AGENT_TOKEN` in `.env` holds its new token.

## VPN mode

With VPN mode, the hub runs a WireGuard interface. Servers and your own devices reach it through the tunnel. With `HINOKO_VPN_ONLY=true`, the hub silently drops every connection from outside the tunnel. [VPN mode](vpn.md) explains how it works.

1. Set the tunnel in `.env`:

   ```
   HINOKO_VPN_ENDPOINT=hinoko.example.com:51820
   HINOKO_VPN_ONLY=true
   COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml
   ```

   - `HINOKO_VPN_ENDPOINT` is the public address of the UDP port.
   - Leave `HINOKO_VPN_ONLY` out to keep the hub reachable outside the tunnel too.
   - `COMPOSE_FILE` makes every `docker compose` command use the VPN compose file.
   - Keep `HINOKO_PORT=127.0.0.1:8080`.

2. Restart:

   ```sh
   docker compose up -d
   ```

3. Issue the token of this machine's agent again, without a tunnel:

   ```sh
   docker compose run --rm hub token rotate local --no-vpn
   ```

4. Put the new token in `.env` as `HINOKO_AGENT_TOKEN`, then restart again:

   ```sh
   docker compose up -d
   ```

5. Open the UDP port. See [Firewall](#firewall).
6. Connect your laptop through the tunnel, then create the administrator account. See [A laptop](#a-laptop).

This machine's agent reaches the hub over an internal Docker network, not the tunnel. It reaches the internet over a second one, `agent-egress`, for projects, the terminal and deployment commands.

In VPN-only mode, put no reverse proxy in front of the hub. Its connections do not come through the tunnel. Skip Caddy. Open `80` and `443` only if this machine's [reverse proxy](#reverse-proxy) serves public project domains.

### Getting the WireGuard configs

Each config is printed once and holds the peer's private key, which the hub does not keep. Move it to its device, import it, then delete the copy.

#### A server

1. Get its config. **Add a server** in the UI shows it with the token. From a shell, `token create` prints the token and, below it, the server's config:

   ```sh
   docker compose run --rm hub token create web-02
   ```

2. On that server, save the block from `[Interface]` to `PersistentKeepalive = 25` as `/etc/wireguard/hinoko.conf`.
3. Bring the tunnel up:

   ```sh
   apt install wireguard-tools        # or your distribution's package
   chmod 600 /etc/wireguard/hinoko.conf
   systemctl enable --now wg-quick@hinoko
   wg show hinoko                     # "latest handshake" within a few seconds
   ```

4. Run the agent as in [Add a server](#add-a-server), with `HINOKO_HUB_URL=ws://10.73.0.1:8080/api/agent`. That is the hub's tunnel address. WireGuard already encrypts the traffic.

#### A laptop

1. Write its config to a file. The command writes only the config to its output. `-T` keeps the explanations out of it.

   ```sh
   docker compose run --rm -T hub vpn peer add laptop > laptop.conf
   ```

2. Copy it to the laptop, then delete it from the server:

   ```sh
   scp server:hinoko/laptop.conf .
   ```

3. Import it. In the WireGuard app for Windows or macOS, choose **Import tunnel(s) from file**, then **Activate**. On Linux, run `wg-quick up ./laptop.conf`.
4. Open `http://10.73.0.1:8080`.
5. On a new hub, create the administrator account with the setup token. Read it on the hub's machine:

   ```sh
   docker compose logs hub | grep setup_token
   ```

   The setup token works once, and only while no account exists. Each restart of the hub makes a new one.

To open [protected domains](vpn.md#protected-domains-in-the-tunnel) in VPN-only mode, the device also trusts the hub's root certificate. The hub makes it once the [tunnel zones](vpn.md#tunnel-zones) are set.

#### A phone

1. Show the config as a QR code in the terminal. `qrencode` comes from the package of the same name.

   ```sh
   docker compose run --rm -T hub vpn peer add phone > phone.conf
   qrencode -t ansiutf8 < phone.conf
   rm phone.conf
   ```

2. In the WireGuard app, choose **+**, then **Scan from QR code**.

**A lost config** cannot be shown again.

- For a device, run `vpn peer remove <name>`, then `vpn peer add <name>`.
- For a server, `token rotate <server>` issues a new token and a new config.

`vpn peer list` shows every peer with its address.

## Update

1. On the hub's machine, check out the latest release, pull its images and restart. In VPN mode, `COMPOSE_FILE` in `.env` must list the VPN compose file.

   ```sh
   git fetch --tags
   git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"
   docker compose pull
   docker compose up -d
   docker compose logs --tail 20 hub   # "hub listening"
   ```

2. On each other server, recreate the agent's container with the image of the same release. Use the same command as when adding the server, with the new tag:

   ```sh
   docker rm -f hinoko-agent
   docker run -d --name hinoko-agent ... ghcr.io/pmharquet/hinoko-agent:vX.Y.Z
   ```

Migrations run at start.

Step 1 can run from the UI. On the **hinoko** project's page, install the new release with **Then deploy** ticked. It updates the hub, the database and the agent of the hub's machine. See [Versions](#versions) and [Deployment](#deployment).

The hub and its agent restart during the update. To follow the restart, run this on the hub's machine:

```sh
docker logs -f hinoko-self-update
```

### From 0.3.0 or older

- **Secrets.** A hub of 0.3.0 or older stored its secrets in clear. Its first start after the update encrypts them with a new key, kept in the new `hub` volume. [Keep a copy of that key](#back-up-and-restore).
- **git as the owner.** Agents of 0.3.0 and older ran git as root. Newer ones run it as the repository's owner, who can't change the files root wrote. After the update, repair each git project once. See [Permission denied from git](#permission-denied-from-git).
- **SSH keys.** SSH keys mounted into the agent's container now serve only root's repositories on a server without git. With git on the server, a fetch uses the keys of the repository's owner, in their `~/.ssh`.
- **Agents on `ws://` to a public address.** The UI generated that URL for a hub opened over `http://<public ip>:8080`. Newer agents refuse it and no longer connect. The hub then loses its terminal and file access to that server. Put the hub behind HTTPS and recreate the agent with a `wss://` `HINOKO_HUB_URL`. Until then, add `-e HINOKO_ALLOW_INSECURE_HUB=true` to its `docker run` before updating it. The token then crosses the network in clear. Agents on a private network, on the VPN or on the hub's own machine are not affected. A tunnel on a public IPv4 range, set in `HINOKO_VPN_ADDRESS`, needs the opt-in too.

## Verify the images

Check an image before installing or updating it. You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later and the [GitHub CLI](https://cli.github.com/).

```sh
image=ghcr.io/pmharquet/hinoko-hub:vX.Y.Z
# the release workflow, run on a release tag or by hand on dev
identity='^https://github\.com/pmharquet/hinoko/\.github/workflows/release\.yml@refs/(tags/v[^/]+|heads/dev)$'
# signature
cosign verify "$image" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "$identity"
# provenance
gh attestation verify "oci://$image" --repo pmharquet/hinoko --cert-identity-regex "$identity"
# SBOMs
gh attestation verify "oci://$image" --repo pmharquet/hinoko --cert-identity-regex "$identity" \
  --predicate-type https://spdx.dev/Document/v2.3
```

- Add `--format json` to the last command to print the SBOMs.
- The same commands check `hinoko-hub-vpn`, `hinoko-agent` and `hinoko-harness`, the image of AI workspaces.
- If one fails, the image was not published by hinoko's release workflow. Don't run it.

What they check:

- The release workflow signs every image without a stored key. Sigstore certifies the workflow's GitHub identity and records the signature in its public transparency log.
- Each image has a build provenance attestation. It names the repository, commit and workflow run the image comes from.
- Each image has one SPDX SBOM per architecture. It lists the system packages of the image and the crates built into its binaries. It doesn't list the npm packages bundled into the web UI. The harness's SBOMs also list the npm and Python packages of its CLIs.
- The registry stores them next to the image. They point to the image but are not part of its list of architectures. `docker buildx imagetools inspect ghcr.io/pmharquet/hinoko-hub:vX.Y.Z` shows only `linux/amd64` and `linux/arm64`.

Images of 0.3.0 and earlier releases are not signed.

## Build from source

For a fork or a branch, build the images instead of pulling the release's.

1. List the compose files in `.env`, with `docker-compose.build.yml` last. Every `docker compose` command then uses them, hinoko's own update included.

   ```
   COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml
   ```

   In VPN mode, build the VPN hub image:

   ```
   COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml:docker-compose.build.yml
   HINOKO_HUB_TARGET=hub-vpn
   ```

2. Start hinoko. The first start compiles the hub and the agent, which takes several minutes on a small server.

   ```sh
   docker compose up -d
   ```

- The images are named `hinoko-hub` and `hinoko-agent` locally. `docker compose pull` skips them.
- Every `up` builds them again, from cache when nothing changed.
- To build the agent of another server, run `docker build --target agent -t hinoko-agent <repository>#<ref>`, then start it with `hinoko-agent` as the image.

## Back up and restore

This section covers hinoko's own data. Projects have their own [backups](#backups).

Everything the hub knows lives in Postgres: the accounts with their two-factor secrets, the tokens, the metrics, the apps that sign in with hinoko and the keys that sign their ID tokens. In VPN mode, it also holds the hub's WireGuard private key and the tunnel's certificate authority.

### From the UI

The **Hub database** section at the top of the **Backups** page backs it up now, or every day or every week. It keeps the number of backups you choose.

- The hub's own agent, the `agent` service of the same Compose project, runs `pg_dump` inside the `db` container. Its version always matches the server's.
- It writes the dump to `/var/backups/hinoko/hub/` on the hub's machine, readable by root only. `HINOKO_BACKUP_DIR` on the agent sets another folder. Set it in `.env`.
- It checks the dump with `pg_restore --list` before keeping it. A dump that fails, or that `pg_restore` can't read, is deleted and never replaces a good one.
- It needs the hub's own agent connected and up to date, and the database served by the `db` service of hinoko's Compose project, as in [Install](#install).
- A backup due while the agent is offline runs once it is back.
- After each automatic backup, the oldest automatic ones beyond the number kept are deleted. Manual ones stay until deleted.
- The last 10 failed attempts stay in the history.
- The download button beside a backup asks for your password again, then saves the dump, a `pg_dump` custom-format file. The activity journal records the download.

The secret key is never part of a backup. [Keep it apart](#the-secret-key).

### By hand

Run these from the hinoko directory:

```sh
# the hub's secret key, once: it does not change
# with HINOKO_SECRET_KEY set in .env, keep that value instead
docker compose cp hub:/var/lib/hinoko/secret.key hinoko-secret.key

# the database; add it to cron for a daily copy
docker compose exec -T db pg_dump -U hinoko -Fc hinoko > hinoko-$(date +%F).dump
```

### Restore

Run these as root from the hinoko directory, with a dump of hinoko's backups or one made by hand. The restore replaces the current data.

```sh
docker compose stop hub agent
docker compose exec -T db pg_restore -U hinoko -d hinoko --clean --if-exists < /var/backups/hinoko/hub/20260131-030000-<id>.dump
docker compose start hub agent
```

Restoring into the same install keeps the key in its volume. To restore on another hub, set its `HINOKO_SECRET_KEY` to the source hub's key.

### Move to a new machine

1. Install hinoko as in [Install](#install), with the same `POSTGRES_PASSWORD`.
2. Set `HINOKO_SECRET_KEY` in `.env` to the content of the saved key file.
3. Start only the database:

   ```sh
   docker compose up -d db
   ```

4. Restore the dump with the `pg_restore` command of [Restore](#restore).
5. Start everything:

   ```sh
   docker compose up -d
   ```

Keep the same `HINOKO_VPN_ENDPOINT`, so the VPN peers keep working. If it changes, rotate their configs. Keep the same `HINOKO_PUBLIC_URL` too. It is the issuer the apps that sign in with hinoko are configured with.

### The secret key

The hub encrypts its secrets in the database with its secret key. They are the two-factor secrets, the signing keys, the WireGuard key, the certificate authority's keys, and the URLs and tokens of the notification channels.

- The key is the file `/var/lib/hinoko/secret.key` in the `hub` volume, made on first start.
- When `HINOKO_SECRET_KEY` is set, its value is the key instead, and the one to keep. A key file left in the volume then decrypts nothing. The hub logs a warning when the two differ.
- A dump cannot be restored without the key. With it, a dump gives every secret away.

Keep the key apart from the dumps, in a password manager or on another machine. Keep the dumps safe too. They hold the accounts and the hashes of their passwords and tokens.

## Accounts

The account made at setup is an administrator. Add the others in **Settings › Accounts**, each with a role:

| Role | Access |
| --- | --- |
| Administrator | Every right: servers, projects, deployments, terminals, settings and accounts. An administrator gets a root shell on every server. |
| Member | The projects an administrator chose for it, and nothing else. It signs in to their [protected domains](#protected-domains) and their [apps that sign in with hinoko](oidc.md). On the hub, it sees its own profile alone: its password, email address, preferences, two-factor setup, sessions and [AI client](#ai-clients) tokens. Its AI clients read its projects. |

Only make administrators of people you would give root to.

For a member, every other route of the API answers `403`. Live updates and terminals are closed to it.

- **Change access** on an account changes its role and its projects.
- Taking a right away, the administrator role or a project, signs the account out everywhere, with the domains and apps it was signed in to. Adding a right keeps its sessions.
- An administrator does not change its own access. Another administrator does.
- The hub always keeps an administrator. The last one can neither lose the role nor delete its account.
- A member reaching a protected domain of another project gets an empty `403` page. An app of another project, or of no project, gets `access_denied`.
- Moving an app to another project, or removing its project, signs the members who lose it out of that app.
- The workspace's [two-factor requirement](#two-factor-authentication) applies to members too.
- Accounts made before roles existed are administrators.
- The activity journal records changes of access.

## Two-factor authentication

An account can ask for a one-time code after its password. The code is a TOTP, the 6 digits of any authenticator app such as Aegis, 2FAS, Google Authenticator or a password manager. Every administrator can open a root shell on every server, so turn it on.

### Set it up

1. Open the **Profile** page and enter your password.
2. Scan the QR code, or type the secret.
3. Enter a first code.
4. Keep the 10 recovery codes shown once. Each works once if you lose the app. The hub keeps only their hashes.

Turning it off, or getting new recovery codes, asks for your password and a current code.

### Require it for every account

1. Set it up on your own account first.
2. On the **Sign-in** page, turn on **Require two-factor authentication for every account**.

The requirement applies to members too. An account without two-factor authentication must set it up at its next sign-in, before doing anything else. Sessions already open stay open. While it is required, no account can turn its own off.

The **Sign-in** page lists which accounts have it on. The security checklist of the hub's server shows an account that has not set it up yet. Until then, whoever has its password can set it up.

### Signing in

- Signing in takes two steps. After a right password, the hub creates no session, only a pending sign-in. It lasts 5 minutes and is deleted after 5 wrong codes.
- A code is accepted within one 30-second step either side of the current one, and only once. A code already used, even a few seconds ago, is refused. Wait for the next one.
- Every way of signing in to the hub goes through this check.
- Wrong codes count in the sign-in limit per address, like wrong passwords.
- The sign-in journal of the **Security** page records wrong codes apart from wrong passwords.
- An account whose code was guessed wrong 10 times in 15 minutes refuses codes for a while.
- Behind a reverse proxy, keep `HINOKO_TRUST_PROXY=true`. Otherwise every wrong code counts against the proxy's address.
- The activity journal records turning it on or off, its reset, new recovery codes and the use of a recovery code.

The secrets are stored in Postgres, encrypted with the hub's [secret key](#the-secret-key).

### Lost the app and the recovery codes

An administrator resets it in **Settings › Accounts**, with its own password. When nobody can sign in, reset it from the hub's machine:

```sh
docker compose run --rm hub user reset-2fa <username>
```

See [Command line](configuration.md#accounts).

## Hub security

- The UI and the API need a sign-in. Passwords are hashed with Argon2id. The session cookie is HTTP-only and `SameSite=Strict`. The hub stores only the hashes of its tokens.
- With an `https` public URL, the session cookie is also `Secure` and named `__Host-hinoko_session`. No other subdomain can set it.
- An account can ask for a one-time code after the password. See [Two-factor authentication](#two-factor-authentication).
- The API refuses a change sent from a page of another origin, sibling subdomains included.
- Changing the password or the username, and setting up two-factor authentication, ask for the password.
- Only the operator can create the first account. It needs a one-time setup token from the hub's logs. The hub's port is published on `127.0.0.1` only.
- With `HINOKO_PUBLIC_URL` set, the hub closes requests for any other host without an answer.
- Failed sign-ins are limited to 10 per address in 15 minutes. Sign-ins still being checked count too.
- The hub checks at most 4 passwords at once. A password that waits more than 2 seconds for its turn gets `429`. A burst of sign-ins cannot use up the hub's memory.
- Each agent authenticates with its own token. You can revoke it at any time.
- The hub encrypts its secrets in Postgres with a key kept outside the database. They are the two-factor secrets, the keys that sign ID tokens, the WireGuard private key, the tunnel's certificate authority and the credentials of the notification channels. [Back up the key](#back-up-and-restore) apart from the database dumps.
- The release images are signed and come with their SBOM. See [Verify the images](#verify-the-images).

Expose the hub behind a reverse proxy with [HTTPS](#https-with-a-reverse-proxy), or only through the [VPN](#vpn-mode).

## Server resources

A server's page charts its CPU, memory and network, and these:

| Chart | What it shows |
| --- | --- |
| **Load** | The load average over 1 minute. A full bar is a load equal to the number of cores. |
| **Steal** | The share of CPU time the hypervisor gave to other machines. A high steal on a VPS means a crowded host. |
| **I/O wait** | The share of CPU time spent idle, waiting for the disk. |
| **Swap** | The share of the swap in use. A server without swap says so. |

The agent reads them from the host's `/proc` with every sample. An agent older than the hub sends none, and its charts say to update it.

**Disk**, below the chart, gives:

- **Forecast**: when the root disk is full, at the trend of the last 7 days. It is a least-squares fit of the disk's hourly use. It needs a day of samples. It says the disk is not filling up when its use is flat or falling.
- **Inodes**: the inodes of the root file system in use. Some file systems, such as btrfs, have no fixed number of inodes. None are shown for them.
- **Docker**: what the images, containers, volumes and build cache take, with their count and what `docker system prune` could reclaim.

The agent sends the inodes and Docker's figures when it connects, then every hour.

**Out-of-memory kills** lists the processes the kernel killed for lack of memory in the last 7 days.

- The agent follows the kernel's kill counter.
- It names the process and its container from the kernel log, read with `journalctl -k` on the host. This needs `-v /:/host` and systemd's journal.
- Otherwise a kill in a container is named after the container, from Docker's events. Any other kill shows as an unknown process.

### Usage by project

A server's page shows what each project uses:

- stacked charts of CPU and memory by project over 1 hour, 24 hours or 7 days, to read each project's share and its peaks;
- the memory and the disk split between the projects, with the free space;
- a table of each project's CPU, memory, network, disk I/O and disk, sorted by any column.

A project's page charts the CPU, memory and network of each of its containers.

| Group | What it counts |
| --- | --- |
| A project | The containers Compose started from the project's folder, by their `com.docker.compose.project.working_dir` label. The built-in **hinoko** project also owns the containers of hinoko's own Compose project. |
| **Other containers** | The containers of no project. |
| **System** | What the server uses beyond its containers, such as its kernel and services. |

CPU counts in shares of the whole server, so the groups add up to the server's chart.

How the agent measures:

- Every minute, it lists the running containers and reads each one's figures from Docker. It makes one quick `one-shot` call per container, so 31 calls a minute for 30 containers.
- Every hour, with the disk report, it measures each project's folder like `du -sx`. It measures the folders one after another, for 30 seconds at most each.
- It splits Docker's images and volumes between the projects whose containers use them, stopped ones included. An image or a volume several projects use is split evenly between them.
- Unused images and the build cache count in the system.
- After `docker compose down`, a project's volumes count in **Other containers** until it starts again.

A container's traffic depends on its network:

| Network | Its traffic counts in |
| --- | --- |
| Its own | The container's. |
| The host's, `network_mode: host` | The system's. |
| Another container's, `network_mode: service:…` or `container:…`, such as behind a VPN sidecar | That container's. |
| `network_mode: none` | Nothing. |

The table marks a container without a network of its own.

Traffic between two containers on the same Docker network counts for both of them. That traffic never reaches the server's network interfaces, so the projects' traffic can exceed the server's. The system's network then reads 0.

A container's memory includes the file cache it uses often, like `docker stats`. The server's used memory leaves out the cache it can free. Containers with a large cache, such as databases, can then add up to more than the server's memory. The system's memory then reads 0.

The hub keeps this history as long as the metrics.

## Projects

A project is a folder on one of the servers, usually a git repository.

1. On the **Servers** or **Projects** page, choose **Add a project**.
2. Pick a folder already on the server in the file browser, or clone a repository URL into a folder of the server.

The server's agent then reports the project's branch, last commit, uncommitted changes and stack.

- A commit, checkout or fetch shows within 15 seconds.
- A file edited on the server without git shows as an uncommitted change within 5 minutes.
- Removing a project removes it from hinoko with its domains, deployments and backup history. Its files and backup archives stay on the server. Its [AI workspaces](#remove-or-delete-a-workspace) are deleted with their files.

### Folders without git

A folder without git, such as files copied by hand or a Compose stack, is a project too, without versions.

- Its card and page say "Folder without git" and show its stack.
- It has no **Version** section, commits or remote, and is never fetched.
- Domains, the reverse proxy, sign-in protection, deployment commands, containers and backups work as for a repository.
- Adding one needs an agent of hinoko 0.3.0 or later. The dialog says when the server's agent is older.
- A folder that gains a `.git`, through `git init` or a clone moved in, becomes a git project at the agent's next scan. It turns back when it loses it. Its settings stay.

The server's root `/` can only be added as a git repository. Backing it up, restoring it or deploying it would touch the whole server.

### How the agent works on projects

The agent works on its server through the host's root, mounted at `/host` with `-v /:/host` and `HINOKO_HOST_ROOT=/host`. `docker-compose.yml` sets them for the agent of the hub's machine.

- It runs as root in its container, so it can read every folder and repository.
- It runs git as the owner of the repository. For a clone, it runs git as the owner of the folder the clone goes into. git gets that user's home, so their SSH keys, config and known hosts apply. Every file git writes belongs to that user, a clone included.
- It clones and fetches over HTTPS or SSH without prompting. Public repositories work as they are. For a private one, use a URL the owner can already fetch, with an SSH key of that user on the server or a token in an HTTPS URL. hinoko never shows the credentials of a remote URL.
- Over SSH, it accepts the key of a host it hasn't met yet. It gives up after 10 seconds without an answer.
- A `core.sshCommand` set in the repository or in the owner's git config replaces these SSH settings. Put a deploy key that serves one repository there.
- In VPN mode, the agent of the hub's machine reaches the hub over an internal network and the internet over a second one, `agent-egress`. It fetches and clones like any other. An install still on a `docker-compose.vpn.yml` older than 0.3.0 has to update it. See [Troubleshooting](#the-hub-machines-agent-cannot-fetch-or-clone-in-vpn-mode).

Which git runs:

- git is the server's own, run in a `chroot` into the mounted root like deployment commands.
- A git older than 2.15 is not used. The agent's own git runs instead, as on a server without git, and the owner's SSH keys no longer apply.
- The agent reads the version once. Restart the agent after a git upgrade.
- On a server without git, the agent's own git runs as the owner, without their SSH keys.

git runs as the owner of `.git` only when no other user can change the repository. Another user could otherwise put their own commands in it, and git would run them as the owner.

- The project's folder and every folder above it must belong to that user or root. Only they may write in them, unless a folder has the sticky bit, like `/tmp`.
- `.git` and the `config` and `config.worktree` in it must belong to that user or root. Only they may write them. A link there counts by the file it points to.
- A group may write them when no other user belongs to it, like the group many systems give each user. For root, no group may.
- The agent reads a group's members from the server's `/etc/group` and `/etc/passwd` only. Don't let a group write there when LDAP or SSSD gives it other members.
- A `.git` link or file, as in a worktree or a submodule, counts by the git folder it leads to. That folder, its `config` and `config.worktree` and every folder on the way must pass the same checks. So must the git folder that a `commondir` file names, in a worktree or in `.git` itself. A symbolic link on the way stops git.
- Root's git config can't widen this with `safe.directory`.
- git runs no hook, neither those of `.git/hooks` nor those of a `core.hooksPath` folder. Put what must run after a version switch in the project's deployment commands.
- When the agent can't read these owners, it doesn't run git.

A clone goes only into a folder that no other user can change. Another user could otherwise rename the clone while git writes it as the folder's owner.

- The folder the clone goes into and every folder above it follow the rules above, with the owner of that folder.
- No other user may write in the folder the clone goes into, even with the sticky bit. In `/tmp`, another user could create the clone's folder first.
- Otherwise adding the project fails before git starts. Clone into a folder such as `/srv` or `/opt`, or into a folder of the user who should own the clone.

An agent of 0.3.0 or older ran git as root. [Permission denied from git](#permission-denied-from-git) shows how to repair the files it left.

### The hinoko project

The **hinoko** project is there from the start. It is the folder hinoko runs from, and it follows stable releases, `v*`.

- The agent of the hinoko machine finds the folder. It is the Compose project of the agent's own container, read through the Docker socket of the mounted root. Set `HINOKO_INSTALL_DIR` on the agent, in `.env`, to name it yourself.
- The project can be renamed or switched to a branch, not removed.
- If hinoko moves to another folder, the new one takes its place, and the old one becomes an ordinary project.
- Only the agent of this hub's own install counts. It writes a random key to the `local` volume it shares with the hub, at `HINOKO_LOCAL_KEY_FILE`, and sends it when it connects.
- An agent on another machine where hinoko is installed too never takes the hinoko project's place. Its hinoko folder can be added as an ordinary project.

### Versions

Each git project follows either a branch or releases. Choose in the **Version** section of its page.

| Mode | What it follows | Actions |
| --- | --- | --- |
| **Branch** | The checked-out branch, compared with the same branch on `origin`. It shows `+N` when it is N commits behind. | **Get the commits** moves it forward, fast-forward only. Another branch of the remote can be picked from the list. |
| **Releases** | The newest git tag matching a pattern, such as `v*` or `v1.*`, in version order. | A newer matching tag shows as `↑ v0.3.0`. **Install** checks out a tag, also an older one to roll back. |

Release patterns:

- `*` stands for any characters, `?` for one.
- Version order puts `v1.10` after `v1.9`.
- Only stable versions count unless unticked. `v2.0.0-rc.1` is a pre-release.
- GitHub and GitLab releases are git tags, so any git host works.

Fetches:

- The agent fetches each git project from its remote every 10 minutes. **Check** does it at once. It needs the same access as a clone.
- When the remote refuses access, the wait doubles after each refusal in a row, up to 6 hours. Any other outcome brings it back to 10 minutes.
- With git 2.29 or later on the server, a fetch leaves the owner's `FETCH_HEAD` as it is.
- When the remote can't be read, the branch and tag lists show the ones already in the repository, with a notice.

Switching:

- Switching is refused while the folder has uncommitted changes, so nothing local is lost.
- Switching changes the files only. When the project has [deployment commands](#deployment), the confirmation offers to deploy right after.

### Deployment

Each project has an ordered list of commands, in the **Deployment** section of its page.

- Until saved, the list is prefilled from the detected stack, such as `docker compose up -d --build`.
- A script of the project folder runs like any command, such as `./deploy.sh`.
- **Deploy** runs them. So does switching version with **Then deploy** ticked.
- Every administrator can edit and run them.

How they run:

- One after the other, in the project folder, as root on the server. The agent `chroot`s into the server's root it has mounted, so `docker compose` and the rest are the server's own, with its paths.
- Names resolve with the server's `/etc/resolv.conf`. When it names a resolver on loopback, such as systemd-resolved's `127.0.0.53`, the agent answers on that address inside its container and passes the queries to Docker's resolver. git and ssh get the same.
- In a login shell, with root's usual environment. Its profile applies, such as the `~/.cargo/bin` rustup adds.
- The first command that fails stops the deployment. A command fails with a non-zero exit code, or after 30 minutes without finishing. At that limit, everything it started is stopped, except a daemon or a process started with `setsid`.
- A command ends with its shell. A process it leaves in the background, such as `./app &`, keeps running, and its later output is not kept. It ends with the agent's container, such as when the agent is updated.
- One deployment or version switch runs at a time per project.
- When the hub loses its connection to the server, or restarts, the deployment is marked failed. Its version switch or its commands go on without their output. Until they end, the server's agent refuses to deploy the project again, to switch its version or to restore one of its backups.

The log:

- The output appears live. It is kept, with who started it, for the last 20 deployments of the project.
- Only the first 512 KB are kept. Past that, the log says it was cut, and the commands go on without their output.

The built-in **hinoko** project deploys with `docker compose pull`, then `docker compose up -d`. A temporary container, `hinoko-self-update`, runs them and outlives the hub and the agent it recreates.

- The pull and its errors show in the deployment's log, such as a missing tag or a package that is not public. A failed pull stops the deployment before anything restarts.
- The deployment is marked successful once the temporary container has started. Run `docker logs -f hinoko-self-update` on the server to follow the restart.
- The pull also refreshes `postgres:18-alpine` to the latest 18.x. That recreates the database container when a minor version came out.
- With an install [built from source](#build-from-source), the same commands rebuild the images.

### Backups

The **Backups** section of a project's page, and the **Backups** page for every project, back up now, set automatic backups, and restore, download or delete a backup.

What a backup is:

- A `.tar.gz` archive, written by the server's agent to `/var/backups/hinoko/<project id>/` on that server. `HINOKO_BACKUP_DIR` on the agent sets another folder, outside every project. See [Change a setting](configuration.md#change-a-setting).
- It is written to a temporary file, then renamed once complete.
- It is readable by root only. It holds the project's files, `.env` included, so treat it as a secret.
- Inside are a `hinoko-backup.json` manifest, the folder under `folder/` and each volume under `volumes/<name>/`.

Volumes:

- When the folder has a Compose file and Docker is reachable on the server, the named volumes of its Compose project are archived too, external ones excepted. Docker is the server's own `docker`, run as root in the mounted root like deployment commands.
- Volumes are copied while the containers run. For a database, have a deployment command or a cron job write a dump into the folder, or stop the stack first.
- Otherwise the backup holds the folder only and says why. Docker is not reachable, the Compose file can't be read, or the project is the built-in **hinoko** one, whose volumes hold the hub's own database.

**Restore** asks for the project's name. Then the agent:

1. extracts the archive next to the folder, refusing absolute paths, `..`, hard links and devices, and never writing through a link;
2. stops the project's running containers;
3. puts the folder and the volumes' content in place;
4. starts the containers again, even when the step before failed;
5. deletes the folder it replaced.

Automatic backups:

- They run every day or every week, at a time chosen in your time zone and stored in UTC.
- A backup due while the server is offline, or while the folder is missing, runs once when it can, then on schedule again.
- After each one, the oldest scheduled backups beyond the number kept are deleted. Manual ones stay until deleted.
- The last 10 failed attempts stay in the history.

Limits:

- One backup or restore runs at a time per project. Deploying the project or switching its version waits for a restore to end.
- A backup or restore cut short by the server going offline or the hub restarting is marked failed. It goes on if the server's agent still runs. Until a restore ends, the agent refuses to deploy the project, to switch its version, to back it up or to restore it again.
- A restore replaces the whole folder. The agent also refuses it while a project in a folder inside it, or around it, is deployed or restored. It refuses to back up such a project until the restore ends.
- A restore and a backup never share files. The agent refuses a restore while a backup, of any project, reads its folder, one inside it, one around it or one of the Docker volumes to put back. It refuses a backup while a restore replaces one of its volumes. Two Compose projects of the same name share their volumes.
- An automatic backup the agent refuses is marked failed and deletes no older one. The next one runs on schedule.

To download a backup, use the download button beside it and type your password again. The hub streams the archive from the server's agent through a link that works once, for a minute. The activity journal records the download.

For a regular copy off the server, use the usual tools. For example, from another machine in a cron job:

```sh
rsync -a root@server:/var/backups/hinoko/ ./hinoko-backups/
```

Deleting a backup in hinoko deletes its archive. Removing a project leaves its archives on the server. Delete them by hand.

### Containers and logs

A server's page lists its containers, stopped ones included, with their state, image, ports and restarts. Each can be started, stopped or restarted.

A project's page lists the containers Docker Compose started from its folder, whose `com.docker.compose.project.working_dir` label is the project's path. It restarts them all at once. The command palette's **Restart a container** does the same.

- The agent reaches the server's Docker through the socket of the mounted root, `/var/run/docker.sock`, so `-v /:/host` is all it needs. `HINOKO_DOCKER_SOCKET` names another socket. See [Change a setting](configuration.md#change-a-setting).
- A container that starts, stops, crashes or changes health shows on these pages within a second or two. The agent follows Docker's events. When it can't follow them, or runs an older version, the pages ask for the list every 10 seconds instead.
- While a list shows running containers, it shows the CPU and memory each one uses, measured every 5 seconds. The agent measures only while a page shows them.
- CPU counts in percent of one core, like `docker stats`. 200 % means two busy cores.
- Memory leaves out the page cache the container could give back. Its limit shows on hover.

Deleting:

- A stopped container can be deleted from its menu. Docker deletes it with its logs and the files it wrote outside its volumes. Its volumes stay.
- A running container has to be stopped first.
- The menu of hinoko's own containers has no **Delete**.
- **Delete unused images** on a server's page deletes every image that no container uses, running or stopped, like `docker image prune -a`. It shows the disk space freed. A deleted image is pulled or built again when a container needs it.

The **Logs** page follows a container's output live. `/logs?server=…&container=…` links to one.

- It shows the last lines, then the new ones, with the error output highlighted, a filter and a pause.
- When the container stops, the log ends. It follows again once the container is back.
- Up to 16 logs are followed at once per server.

The activity journal records the starts, stops, restarts, deletions and image cleanups done from hinoko. It also records the restarts Docker does by itself through a restart policy, as Docker reports them. It writes one entry per container and per hour at most, with the count of restarts in between, so a container crashing in a loop does not flood the journal.

### Databases

A project's page lists its databases and lets you browse them read-only:

- PostgreSQL, MySQL and MariaDB servers among the project's containers. The image says which: `postgres`, `postgis/*`, `mysql`, `mariadb` and their `bitnami/*` variants, whatever the tag or registry.
- SQLite files in the project's folder, found by their header. The search goes 6 folders deep, reads at most 20,000 entries and lists 32 files. It skips `node_modules`, `.git`, `vendor`, virtual environments and build caches, and follows no link. A search that reaches a limit leaves out the files it did not get to, and the UI does not say so.

For each one it shows the engine, version, container or file, and size. **Browse** opens its tables with their estimated rows, a table's columns, keys and indexes, its rows 100 at a time sorted by any column, and a SQL editor.

How the agent reads them:

- A server runs its own client, `psql`, `mariadb` or `mysql`, through `docker exec`, like a container shell. No port is published, and the agent joins no network.
- It signs in with what the container's environment holds: `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB`; `MARIADB_ROOT_PASSWORD` or `MYSQL_ROOT_PASSWORD`, else `MARIADB_USER` or `MYSQL_USER` with its password; their `_FILE` variants and Bitnami's names. When none works, the section asks for a user and password. The hub stores the password encrypted with its [secret key](#the-secret-key) and never sends it back to a browser. **Forget sign-in** deletes it.
- The agent opens a SQLite file read-only and immutable. It takes no lock and writes nothing next to it. Changes still in a write-ahead log (`-wal`) show once the app checkpoints them.

Read-only and bounded:

- A query runs in a read-only transaction, one statement at a time, and stops after 15 seconds. The engine refuses writes: `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `DROP`, a second statement or a `COMMIT`. On MariaDB a compound statement, `BEGIN NOT ATOMIC … END`, can end the transaction, and on MySQL and MariaDB a stored procedure can. The SQL editor runs MariaDB queries, and MySQL queries of a login that may run a routine, only as the reader account below. A SQLite file can attach no other file.
- A result holds at most 1,000 rows and 4 MB. Values longer than 16 KB are cut. The UI says when a result is cut.
- Each server runs at most 4 reads at once.
- The activity journal records each query run from the SQL editor, with its account, project, database and first 500 characters. Browsing tables is not recorded.

The reader account:

A read-only transaction covers the data of its own session only. A superuser could still write files, open another connection or change the server. So a login that can do more than read never runs a query itself. The agent signs in as `hinoko_reader` instead.

- The agent creates `hinoko_reader` with the login the first time it reads the server. It makes one random password per container at each agent start and keeps it in memory only. Every privileged login of the container sets that same password, so two logins reading at once don't lock each other out. In MySQL 8.0.3 and later the account keeps no password history, so a history policy doesn't refuse that password.
- PostgreSQL: a role with `LOGIN` and `BYPASSRLS`, a member of `pg_read_all_data` only, with read-only transactions by default. It is no superuser and can't create roles or replicate. It reads every table, view and sequence of every database.
- MySQL and MariaDB: `'hinoko_reader'@'localhost'` with `SELECT` and `SHOW VIEW` on `*.*` and no other right.
- A login counts as privileged when it can do more than read. In PostgreSQL that is a superuser, a role with `CREATEROLE` or `REPLICATION`, or a member of `pg_write_server_files`, `pg_execute_server_program`, `pg_read_server_files` or `pg_signal_backend`. A member of such a role counts too, even without inheriting its rights, since `SET ROLE` reaches them. In MySQL and MariaDB it is an account with a global right other than `SELECT`, `SHOW VIEW` or `SHOW DATABASES`, also through a role:
  - Every role the account may set counts, active or not, and the roles granted to those roles, since a query may run `SET ROLE`. MySQL's mandatory roles and the rights MariaDB grants to `PUBLIC` count too.
  - The agent reads them as the login itself, with `SHOW GRANTS` after `SET ROLE ALL` in MySQL 8, and after setting each role in turn in MariaDB. A role that only reads keeps the login usable as it is. Rights the agent can't read count as privileged.
  - A routine the account may call that runs with another account's rights, `SQL SECURITY DEFINER`, counts too. A query could run it with `CALL`.
  - A right to run one routine counts whatever the routine, since the account may not see it. MySQL hides a routine granted through a role, and MariaDB one granted to `PUBLIC`.
  - MySQL 5.7 has no roles, so only its rights count.
  - A proxy user, `GRANT PROXY`, gets the proxied account's rights at sign-in only, and the agent reads those. A query can't switch to another account.

  The images' default logins, `postgres`, `POSTGRES_USER` and `root`, are privileged.
- When the agent can't create the account, or the server refuses its sign-in, the section shows **Read-only account failed** with the engine's message on hover. It never falls back to the privileged login. A login that may create neither roles nor users but has one of these rights fails the same way, and so does a `pg_hba.conf` line that rejects `hinoko_reader`. Enter a login that reads only in the form below it.
- A login that already reads only, such as an app user, is used as it is. The agent checks it again at every read, since its rights may grow.
- MariaDB: the SQL editor runs queries only as `hinoko_reader`, whatever the login. A compound statement can commit the read-only transaction, turn the session read-write, then write with the login's own rights.
- MySQL: the SQL editor runs the queries of a login that may run a routine, with `EXECUTE` on a database, on every database or on one routine, only as `hinoko_reader`, which has no `EXECUTE`. A procedure with `SQL SECURITY INVOKER` can run `COMMIT` and `SET SESSION TRANSACTION READ WRITE`, then write with the rights of the login that calls it. A function can't, so it needs no such rule. A login without `EXECUTE` still runs its queries itself.
- A login that can't set up the reader still browses its tables, rows and structure as itself. The agent writes those statements and quotes every name. Its SQL editor shows **For this user, queries run only as hinoko_reader.** To use the editor, enter a login that may create users, such as `root`, or grant the login `CREATE USER` and `SELECT, SHOW VIEW ON *.* WITH GRANT OPTION`.
- PostgreSQL 13 and older have no `pg_read_all_data`. The reader lists the tables and their structure, but reading rows fails with `permission denied`. Enter a login that reads only, granted `SELECT` on the tables.
- Remove the account with `DROP ROLE hinoko_reader;` or `DROP USER 'hinoko_reader'@'localhost';`. The agent creates it again at its next read.

What a query can't do, signed in as the reader:

- MySQL and MariaDB: `SELECT … INTO OUTFILE` or `INTO DUMPFILE` and `LOAD_FILE()` need the `FILE` right, so they fail or read `NULL`. `SET GLOBAL`, `KILL` on another account's session and `CREATE TEMPORARY TABLE` are refused.
- MySQL and MariaDB: a compound statement or a procedure can end the read-only transaction, but the reader has no right to write, run a routine, create users or change the server. Before each query of the SQL editor that runs as the reader, the agent checks that the reader may only read, on every database and table, with no role. A right granted to `PUBLIC`, such as `GRANT INSERT ON appdb.* TO PUBLIC`, or the right to run a routine, makes the query fail with **The read-only account hinoko_reader failed.** The reader can change its own password. The next read finds it refused and sets the reader up again. The statement timeout still stops the query after 15 seconds.
- PostgreSQL: `COPY … TO` a file or `PROGRAM`, `lo_export()`, `pg_read_file()`, `pg_reload_conf()` and `pg_terminate_backend()` on another role's session are refused. `set_config('role', …)` can't switch to another role, and `nextval()` can't move a sequence. `dblink` and `postgres_fdw` can't sign in without a password, and with a trusted local sign-in they can't sign in at all.
- PostgreSQL with `dblink`: the reader reads every table, the passwords that foreign servers and subscriptions keep in the catalogs included. `dblink` could sign in with one of them. So the SQL editor runs no query in a database where `dblink` is installed. Browsing its tables still works.

The SQL editor also refuses, before the query reaches the server, the names of functions and statements that act beyond the transaction. In MySQL and MariaDB a query must begin with `SELECT`, `WITH`, `TABLE`, `VALUES`, `SHOW`, `DESCRIBE` or `EXPLAIN`, and may not name `INTO OUTFILE`, `INTO DUMPFILE`, `LOAD_FILE`, locks or sequences. In PostgreSQL it may not name `dblink`, `postgres_fdw`, the large object functions, `set_config`, `nextval`, `setval`, `pg_terminate_backend`, `pg_cancel_backend`, the server file functions, or `query_to_xml` and other functions that run a query given as text. A table or column with one of these names, even in a string, is refused too. This list is a second layer. It reads names, so it can be fooled.

What still works:

- A query that knows the password of another account can sign in through an extension like `dblink`, or a foreign server that holds that password, when the server asks for a password. It then writes with that account's rights. The editor refuses queries where `dblink` is installed, but other extensions may connect the same way.
- A view or a `SECURITY DEFINER` function runs with the rights of its owner. One that an administrator wrote to write or reach the server still does so when the reader calls it. In MySQL and MariaDB the reader may call no routine, but a view can still call one.
- A login used as it is keeps its own rights outside the data. In PostgreSQL, a query that hides a function's name from the editor can end or cancel the login's other sessions, such as the app's.
- A query can lock rows with `SELECT … FOR UPDATE` in MySQL and MariaDB, and keep other writers waiting for 15 seconds.
- A heavy query uses the server's CPU and memory for 15 seconds.

`HINOKO_AGENT_DATABASES=false` on an agent refuses every read of its server's databases, even if the hub is compromised. Set it as described in [Configuration](configuration.md). An older agent does not report databases, and the section says to update it.

### AI workspaces

The **AI agent** section of a git project runs a coding agent, such as Claude Code or Codex, on a clone of the project. The AI agent works on a branch of its own, `ai/<name>`. You review its changes in hinoko, then commit and push the branch. Deploy it afterwards like any branch, from [Versions](#versions). Read [the security model](#ai-workspace-security) first. Code the AI agent writes runs as root when you deploy it.

#### Set up AI workspaces

A workspace needs, on the project's server:

- **Linux.** Agents on other systems report no workspaces.
- **Terminals on.** The agent drives each workspace through its terminal, so `HINOKO_AGENT_TERMINAL=false` turns workspaces off too. See [Turn terminals off](#turn-terminals-off).
- **The firewall guard.** Before the first workspace starts, the agent loads the nftables rules that drop what goes to the cloud's metadata address. With `HINOKO_FIREWALL=false` it refuses to start a workspace. Only `HINOKO_WORKSPACE_FIREWALL=false` lets one start without the guard. Set it for a machine that has no cloud metadata, such as Docker Desktop.
- **An agent of the hub's version.** An older agent does not report workspaces. The section then asks you to update it.
- **Docker access.** The agent makes the containers, like it does for the scanner.

The agent pulls the harness image on its own when the server lacks it. It is large, so pull it first to skip the wait of the first workspace:

```sh
docker pull ghcr.io/pmharquet/hinoko-harness:vX.Y.Z
```

Use the hub's version for `vX.Y.Z`. Check the image like the others, see [Verify the images](#verify-the-images). `HINOKO_WORKSPACE_IMAGE` on the hub names another image, such as a mirror. Set `HINOKO_WORKSPACE_DIR` on an agent to keep the workspaces' files elsewhere than `/var/lib/hinoko/workspaces`, and `HINOKO_WORKSPACE_MAX_ACTIVE` and `HINOKO_WORKSPACE_IDLE_MINUTES` on the hub to change the [limits](#ai-workspace-limits). They are listed in [Configuration](configuration.md).

Workspaces are for administrators, like terminals.

#### Create a workspace

1. Save the project's **Push access**: a token or a deploy key scoped to the repository. A public repository clones without one, but pushing needs it. See [AI workspace credentials](#ai-workspace-credentials).
2. **New workspace**. Enter:
   - a name, up to 64 letters, digits, dots, dashes or underscores, not starting with a dot or a dash. The branch is `ai/<name>`, and a project holds one workspace per name;
   - a [preset](#ai-agent-presets): Claude Code, Codex, opencode, Aider, Goose, or one you added;
   - the base branch, which is the remote's default branch when empty;
   - the API keys of that AI agent, or **Use my subscription tokens** when you saved yours in your profile;
   - **Give it the Docker socket**, which you leave off. See [the security model](#ai-workspace-security).
3. **Create**. The workspace shows **Creating** while the agent pulls the image if needed and clones the project's remote. That can take a few minutes the first time. It then shows **Running**, or **Failed** with the error in a tooltip. Remove a failed workspace, fix the cause, then create it again.

The project needs a git remote that the server can clone. A folder project, and a remote URL that holds credentials, are refused. Put credentials in **Push access**, never in the URL.

The commits are by your account: its username as the name, and the email of your profile. Add an email to your profile first, or the workspace is refused with "Your account has no email for the commits". Every commit of a workspace has that author, whoever commits.

#### Work in a workspace

- **AI agent** opens the preset's command in the terminal, in `/workspace`. **Shell** opens a shell in the same container.
- Both are tmux sessions. Closing the terminal leaves them running, and opening it again finds them as they were. A **Stop** or an [idle stop](#ai-workspace-limits) ends them.
- **Changes** shows the files changed since the last commit and their diff. A list or a diff over its size limit is cut, and the panel says so.
- Enter a message, then **Commit**. It commits every change, new files included, with hooks off.
- **Push** sends `ai/<name>` to the project's remote, never forced. When the remote branch has commits the workspace lacks, the push is refused. Pull them in the shell, then push again.
- Open the project's **Versions**, fetch, then deploy the branch with the project's deployment commands. Review the diff first.

#### AI agent presets

A preset says which AI agent a workspace runs. **Settings** lists them.

- The built-in presets run Claude Code (`claude`), Codex (`codex`), opencode (`opencode`), Aider (`aider`) and Goose (`goose session`) from the harness image. They can't be changed.
- **Add a preset** adds a custom one: its name, its command, an image built from the harness or left empty for the harness itself, the variables of its API keys and subscription tokens, and the folders of its home to keep, such as `.gemini`.
- Build a custom image `FROM` the harness image. The workspace runs it as uid 60317 and needs tmux and git in it.
- A workspace keeps the preset it was made from. Changing or deleting a preset changes nothing for existing workspaces.

Variables per built-in preset:

| Preset | API keys | Subscription token |
| --- | --- | --- |
| Claude Code | `ANTHROPIC_API_KEY` | `CLAUDE_CODE_OAUTH_TOKEN` |
| Codex | `OPENAI_API_KEY` | `CODEX_AUTH_JSON` |
| opencode, Aider, Goose | `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY` | none |

#### AI workspace credentials

hinoko stores every credential encrypted with its [secret key](#the-secret-key) and never shows it again. A workspace's container gets them as environment variables, so anything the AI agent runs can read them. Give it credentials scoped to the work.

- **API keys** belong to one workspace. Set them when creating it, or later from its menu. A change applies at its next start.
- **Subscription tokens** belong to your account, under **Profile**. Only the workspaces you create with **Use my subscription tokens** get them, and only you can start such a workspace or open its terminals. Other administrators can still stop it, review, commit, push and remove it. hinoko never shares a subscription between accounts, and runs only the official CLIs with your own token. An account holds 8 tokens at most.
- **Push access** belongs to the project. A token goes to the remote's host over HTTPS, with `x-access-token` as the username unless you set another. A deploy key is used over SSH and replaces every other key. Use a token or deploy key limited to this repository, never your own SSH key.

Get a subscription token:

- **Claude Code.** On your own machine, run `claude setup-token` and sign in with your Claude subscription. It prints a long-lived token. Save it under **Profile** as `CLAUDE_CODE_OAUTH_TOKEN`.
- **Codex.** On your own machine, run `codex login` and sign in with ChatGPT. Save the content of `~/.codex/auth.json` under **Profile** as `CODEX_AUTH_JSON`. The harness writes it to `~/.codex/auth.json` of the workspace once, and keeps the file Codex refreshed afterwards.

Get push access:

- **A deploy key.** Generate one with `ssh-keygen -t ed25519 -N "" -f deploy_key`, add `deploy_key.pub` to the repository's deploy keys with write access, and save `deploy_key` as the project's push access. Delete both files from your machine afterwards.
- **A token.** On GitHub, a fine-grained token limited to this repository, with the **Contents** permission set to read and write. Another host has an equivalent. The remote must be an HTTPS URL.

#### AI workspace security

Each workspace is a container on the project's server:

- It runs the preset's image, the `hinoko-harness` image of the hub's version by default, as an unprivileged user (uid 60317). It has no capability, can't gain privileges, and has no Docker socket, none of the server's files and none of hinoko's settings or tokens.
- It mounts only its clone and the folders of the AI agent's home that its preset keeps, such as `.claude` for a sign-in. They are in `HINOKO_WORKSPACE_DIR` on the server, `/var/lib/hinoko/workspaces` by default.
- It runs on the `hinoko-workspaces` network, with no published port. Workspaces can't reach each other, and the firewall drops what goes to the cloud's metadata address (`169.254.0.0/16`, `100.100.100.200` and `fd00:ec2::254`). Outbound internet access stays open, because the AI agent needs its provider and the remote.
- It gets 2 CPUs, 4 GiB of memory and 1,024 processes at most.
- Every git command on the clone runs inside the container: the clone itself, status, diff, commit and push. A hook or a `core.fsmonitor` the AI agent writes runs nowhere else. The agent refuses to run git, a scan or a deployment on a folder of `HINOKO_WORKSPACE_DIR`.
- **Give it the Docker socket** mounts the server's Docker socket. The AI agent then has root access on the server. Tick it only for an AI agent you trust as much as an administrator.

What stays yours to check:

- Credentials are readable by the AI agent, as said in [AI workspace credentials](#ai-workspace-credentials).
- A deployment runs the project's commands as root on the server, and builds the code of the branch. Code the AI agent wrote therefore runs as root when you deploy it. Read the diff and the project's deployment files, such as the `Dockerfile` and compose files, before you deploy an `ai/` branch.
- Deploy an `ai/` branch to a server you can lose, or merge it through your usual review first.

#### AI workspace limits

- A server runs `HINOKO_WORKSPACE_MAX_ACTIVE` workspaces at once, 4 by default, from 1 to 100. Creating or starting another is refused with "This server runs as many AI workspaces as it allows". Stop one first.
- A workspace with no terminal open for `HINOKO_WORKSPACE_IDLE_MINUTES` stops by itself, 120 minutes by default. `0` never stops one. It stops even while an AI agent works in its session, so keep a terminal open for a long task.
- **Stop** stops the container and its sessions. Its clone and the kept folders of its home stay. **Start** starts it again, with the keys, tokens and push access saved since.

#### Remove or delete a workspace

- **Remove** takes the workspace and its container out of hinoko. Its files stay in `HINOKO_WORKSPACE_DIR` on the server, and hinoko no longer lists them. Delete them by hand when you don't need them.
- **Delete its files on the server too** removes the clone and the kept folders as well. Work that was not pushed is then lost for good. The server must be online. The workspace's own `ai/<name>` branch on the remote is never touched.
- When the server is offline, **Remove** alone works. Its container goes when the agent connects again.
- Removing a project or a server deletes its workspaces with their files, except those removed before. A server that is offline deletes them when its agent connects again. A server removed while offline deletes them once it is added again under the same name.
- Files go only for a workspace hinoko deleted. A hub restored from an older backup, which doesn't know newer workspaces, leaves their files on the server.

The activity journal records each workspace created, started, stopped, committed, pushed and removed, and each change of their credentials, by variable name only.

#### AI workspace troubleshooting

- **"This server's agent doesn't run AI workspaces" (`workspaces_unavailable`).** The agent is older than the hub, or runs on something other than Linux, or has terminals off. Update the agent, then set `HINOKO_AGENT_TERMINAL` to `true`. See [Update](#update).
- **A workspace stays on "Creating", then shows "Failed".** Hover the error. For an image pull, check that the server reaches `ghcr.io`, or run `docker pull ghcr.io/pmharquet/hinoko-harness:vX.Y.Z` on it and read the error. Behind a mirror, set `HINOKO_WORKSPACE_IMAGE`. For a clone, check that the project's remote is reachable and that the repository is public or has a [push access](#ai-workspace-credentials) that can read it.
- **The agent refuses to start a workspace without the firewall.** `HINOKO_FIREWALL=false` is set. Turn it back on, or set `HINOKO_WORKSPACE_FIREWALL=false` on a machine with no cloud metadata.
- **"The remote branch has new commits" (`push_rejected`).** Open the shell, run `git pull --rebase`, then push again. A push is never forced.
- **A push asks for credentials, or fails with "authentication failed".** Check the project's push access: the token's repository and write permission, or the deploy key's write access. A token only works over an HTTPS remote, a deploy key over SSH.
- **"There's nothing to commit".** The workspace has no change since its last commit.
- **"This workspace uses another account's subscription" (`workspace_not_yours`).** Only the account that created it can start it or open its terminals.
- **"The workspace is gone from the server" (`workspace_missing`).** The agent doesn't know the workspace any more, for instance after its folder was deleted by hand. **Remove** it, then create it again.
- **"This server runs as many AI workspaces as it allows".** See [limits](#ai-workspace-limits).

## Network and domains

A project's domains are listed on its page, and every project's on **Network & domains**.

The hub checks each domain every 10 minutes, and at once with **Check now**:

- its DNS records, A and AAAA;
- `GET /` over HTTPS;
- the certificate, verified like a browser would.

| Status | When |
| --- | --- |
| **Down** | The name does not resolve, cannot be reached, answers a server error `5xx` or presents an invalid certificate. |
| **Needs attention** | The certificate expires within 14 days. The name points elsewhere than the project's server. Nothing listens on the domain's port, or another project's container publishes it. |

The activity journal records a domain going down, coming back, and its certificate starting to expire.

### Traffic and uptime

The chart button of a domain's row shows its traffic and availability over the last hour, 6 hours, day or week.

**Traffic** gives the requests by status class, the response time at the median and the 95th percentile, and the bytes received and sent, minute by minute.

- Only the domains the server's [reverse proxy](#reverse-proxy) serves are counted.
- Caddy counts the requests of each name. The agent reads those counters on Caddy's admin socket every minute. Nothing is reloaded and no log is read.
- A name under a wildcard domain counts for the wildcard.
- Requests on port 80, which only redirect to HTTPS, are left out.
- Response times are estimates within the buckets of Caddy's histogram.
- The p95 of a period is the average of its minutes' 95th percentiles, weighted by their requests. It is not a percentile of the whole period.
- Caddy also keeps counters for names it doesn't route, and for routed names requested with a port. An older configuration kept for an open WebSocket keeps its counters too. Past 1,000 such names in all, or once the counters outgrow 16 MiB, the agent replaces the proxy's container to start them over. It does so at most once every 10 minutes. This closes open WebSocket connections and briefly interrupts the proxy. A configuration change leaves them open for up to 24 hours.
- While the counters can't be read, the panel says since when requests aren't counted.

**Uptime** is the share of the domain's checks that did not find it down, over the last 24 hours, 7 days and 30 days.

- Time without checks, while the hub is stopped, does not count.
- The checks chart gives each check's response time, in red when it found the domain down.

**Top paths and clients** lists the paths without their query, and the client addresses, seen most often in the last lines of the [access log](#access-log). It needs the access log on. The agent reads them when the panel opens, and the hub keeps none of them.

Traffic and checks are kept as long as the server metrics, and deleted with them. An agent older than the hub counts nothing, and the panel says to update it.

### Behind a CDN

If the server's firewall lets only Cloudflare's addresses reach port `443`, let the hub's address in too. Until then, the hub cannot connect to the origin. While Cloudflare serves the name, the domain then needs attention rather than being down.

The origin needs a publicly trusted certificate, like the Let's Encrypt ones of hinoko's proxy. Cloudflare's **Full (strict)** mode expects one too. A Cloudflare Origin CA certificate fails the check.

A domain proxied by Cloudflare resolves to Cloudflare's addresses, and its HTTPS check only meets Cloudflare's edge. hinoko recognizes Cloudflare. It doesn't recognize other CDNs yet.

- A name whose addresses are all Cloudflare's, or Cloudflare's and the server's, shows as **Behind Cloudflare** in place of where it points. It gets no "points elsewhere" warning. A name with one address that is neither still gets it, as a record left pointing elsewhere.
- Cloudflare's published ranges, [IPv4](https://www.cloudflare.com/ips-v4) and [IPv6](https://www.cloudflare.com/ips-v6), are built into the hub. The hub downloads them again at start, then every day, and an hour after a failure. A failed download, or a list that does not read in full, keeps the ranges in use.
- The check through Cloudflare stays as it is. Its rows say **HTTPS (Cloudflare)** and **Certificate (Cloudflare)**.

Alongside it, the hub checks the origin:

- It connects to the server's own public addresses on port `443`, never to an address a DNS answer gave.
- It uses the domain as the TLS name and `Host`, verifies the certificate against the public roots, and asks for `/`.
- It checks the public addresses the server's agent reports, those of its network interfaces. A server behind NAT has none, and its row says the origin is not checked.

This check catches a certificate of the server's [reverse proxy](#reverse-proxy) that failed to renew. Visitors would see Cloudflare errors, `526`.

The origin marks the domain down when it:

- fails the TLS handshake or the request;
- answers a server error;
- presents an invalid certificate;
- refuses the connection or lets it time out, while the check through Cloudflare fails too.

The origin's certificate expiring within 14 days needs attention. The activity journal records it like the public one.

## Reverse proxy

hinoko can run a reverse proxy on each server, driven by the domains of its projects.

1. Point each domain's DNS at the server.
2. Open `80/tcp` and `443/tcp`. See [Firewall](#firewall). The certificate challenge comes in on port 80.
3. On the server's page, choose **Reverse proxy › Enable**. It starts `hinoko-proxy`, a [Caddy](https://caddyserver.com) container.

What it serves:

- A domain with a port is served at `https://<domain>` and forwarded to `127.0.0.1:<port>` on the server.
- A domain that leads to a container is forwarded to that container. See [Domains that lead to a container](#domains-that-lead-to-a-container).
- A domain that redirects gets the redirect from the proxy. See [Domains that redirect](#domains-that-redirect).
- A wildcard such as `*.example.com` covers the names one level below it, like `a.example.com`. It covers neither `example.com` nor `a.b.example.com`.
- An exact name wins over the wildcard above it.
- `http://` redirects to `https://`.
- A name no domain declares gets no answer at all. The connection is closed.
- Responses carry no `Server` header.

A domain is left out when:

- it has no port, container or redirect;
- its port is 80 or 443;
- a domain of another project leads to the same port;
- a container of another project publishes that port.

Its row, on the project's page and on **Network & domains**, and the panel say why.

Certificates:

- They come from Let's Encrypt, without an account email. Let's Encrypt no longer sends expiry emails, and hinoko's domain checks already warn 14 days before a certificate expires.
- A wildcard such as `*.example.com` gets no wildcard certificate, which would need access to the DNS. Each name one label under it gets its own certificate the first time it is asked for, through on-demand TLS. Caddy first checks with a loopback-only endpoint that the name is declared.
- The first visit of a new name under a wildcard waits a few seconds for its certificate. Let's Encrypt's rate limits apply.

Routes:

- The routes follow the domains. Adding, removing or re-porting a domain, a port conflict appearing or going, removing a project and the agent reconnecting all send the whole configuration again.
- Caddy switches without dropping connections.
- A WebSocket already open stays open for up to 24 hours after a change, then closes. This holds for a domain removed or restricted, sign-in protection turned on, a route closed by tunnel-only mode and a banned address. New requests follow the change at once.
- Caddy keeps the configuration a WebSocket was opened on until it closes. After more than 50 changes within 24 hours, the agent replaces the proxy's container to free them, at most once every 10 minutes. This closes open WebSocket connections and briefly interrupts the proxy.
- If Caddy refuses a configuration, it keeps the routes it had, and the panel shows why.

**Disable** stops and removes the container. `/var/lib/hinoko/proxy` stays, so its certificates are reused next time. **Try again** applies the configuration again after a failure. The activity journal records enabling, disabling and failures, once per distinct error.

### How the proxy runs

- The container uses the server's network, `--network host`, and restarts unless stopped.
- Its root file system is read-only. It runs with `no-new-privileges` and no capability but binding ports below 1024.
- It sees nothing of the server but `/var/lib/hinoko/proxy`, readable by root only. The certificates are in `data/`, and its last configuration in `config/`.
- Caddy's admin API listens only on a unix socket in that folder, `admin/caddy.sock`, mode `0600`, never on a TCP port. The agent loads the configuration through it.
- With wildcards, Caddy also asks its own loopback-only endpoint, `127.0.0.1:20190`, before getting a certificate.
- When the server reboots, Docker starts the container again with its last routes, before the agent is back.
- Docker keeps the container's output in files of 20 MB, five at most, so the [access log](#access-log) cannot fill the disk.

The agent refuses to start the proxy while something else listens on port 80 or 443, and names it, a process or a container. Stop that web server, or put its sites behind hinoko's proxy as domains with a port.

The proxy needs Docker and the server's root, `-v /:/host -e HINOKO_HOST_ROOT=/host`. See [Add a server](#add-a-server). Without them, the panel says why the proxy can't run.

The image is `caddy:2.11.9`, pinned by the digest of its multi-arch index, so amd64 and arm64 servers both resolve it. A moved tag on Docker Hub changes nothing.

```
caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
```

- It is pulled the first time.
- `HINOKO_PROXY_IMAGE` on the agent names another one: a mirror, a newer version, a plain `name:tag` or a reference with a digest. It is used when the container is next recreated. See [Change a setting](configuration.md#change-a-setting).

A newer agent recreates a `hinoko-proxy` once, the first time it applies a configuration, when the container:

- was started by an older agent from `caddy:2.11.9`;
- or was created by an agent before 0.3.0, which kept every line of output, unless its log is already bounded.

The proxy is then down for a few seconds.

### Domains that lead to a container

A domain can lead to a container of its project instead of a port of the server. Agents of 0.3.0 and later do it.

1. In the domain's target, or when adding a list, choose **Container**.
2. Pick the Compose service and the port inside its container. The services and the ports they expose are suggested.

Nothing needs to be published with `ports:` in the Compose file. The proxy shares the server's network and reaches the container at its address on one of its Docker networks.

Which container:

- The one Docker Compose started for that service from the project's folder, whose `com.docker.compose.project.working_dir` label is the project's path.
- For the built-in **hinoko** project, the one of that service in hinoko's own Compose project.
- Containers of `docker compose run` are not taken.
- A container target is the project's own. Two projects may lead to the same service name and port without sharing anything. The domain checks do not look for a listening port on the server.

Several containers, started with `--scale`:

- Every running container the proxy reaches is an upstream, and requests go round robin.
- A request that cannot connect to one tries another.
- The application's own `5xx` answers pass through untouched.
- A stopped container leaves the rotation within a second, when the agent sees its Docker event.
- A running container on no reachable network is skipped. The others still serve.
- With a single container, nothing changes.

Keep a visitor on the same container:

- Turn on **Keep visitors on the same container** under the domain's proxy line. It is off by default.
- A cookie named `lb`, set by the reverse proxy, names the container that served the visitor. It lasts until the browser closes.
- A request with the cookie goes to that container while it runs. The cookie holds a hash of the container's internal address and port. It has no secret, so a visitor can work out that address. It gives no access to it.
- A request without the cookie, or whose container is gone, goes to the next container round robin and gets a new cookie.
- A container that stops answering stays chosen until the agent updates the proxy, about a second after it stops. Requests with its cookie wait until then, and fail if it does not answer.
- Use it for an app that keeps sessions in memory. An app that shares its sessions needs no cookie.
- With a single container, the proxy sets no cookie.
- An agent older than this option keeps spreading round robin.

Networks:

- The proxy reaches the container on a `bridge` network that is not `internal`, such as the project's `default` network. It uses the container's IPv4 address, else its IPv6.
- A container only on internal networks, with `network_mode: host` or `none`, or on an overlay is not reached.
- While the container is missing, stopped or not reached, the domain answers `502`. Its row says why, with the networks the container is on. The domain's checks see that `502` like any other answer.

Following changes:

- The agent looks the container up again when Docker says a container started, stopped or changed networks. It waits half a second, so a `docker compose up` settles. It also looks every 5 minutes.
- A recreated container is followed within a second or so. Caddy reloads only when an address changed.
- The agent only follows while it is connected to the hub. It looks again when it reconnects.

An agent before 0.3.0 cannot do it. Its server leaves those domains out and keeps routing the others. The panel and the domain's row say the agent needs updating.

### Domains that redirect

A domain can send its visitors to another address instead of an app, such as `www.example.com` to `example.com`, or an old domain to a new one.

1. In the domain's target, or when adding a list, choose **Redirect**.
2. Type the destination.
3. Pick the status code, and whether to keep the path and query.

| Option | Effect |
| --- | --- |
| **308 permanent** | The default. Browsers and search engines remember that the move is for good. |
| **307 temporary** | Browsers and search engines don't remember it. |
| **Keep the path and query** | On by default. Adds what was asked for after the destination's path. With `https://example.com/blog/`, `https://www.example.com/a?b=1` goes to `https://example.com/blog/a?b=1`. Off, every request goes to the destination itself. |

Both codes keep the method and body of the request. A destination with a query or a fragment cannot keep the path.

The destination:

- It is a domain name or an `https://` URL, with a path or a port if needed. `example.com` stands for `https://example.com/`.
- `http://`, other schemes, IP addresses, a user or password, and names that only exist inside a network are refused.
- The domain's own name, or a name under a wildcard domain, is refused too. It would redirect forever.
- It is used as written. Braces are not read as Caddy placeholders.

How it works:

- The proxy answers the redirect itself, without any app or port.
- The name still gets its own certificate, so `https://` on the old name works. `http://` first redirects to `https://` on the same name.
- On a project with [sign-in protection](#protected-domains), visitors sign in before they are redirected. With `HINOKO_VPN_ONLY=true`, the name stays closed outside the tunnel like the others.
- [Access limits](#access-limits) apply. [Response headers](#response-headers) do not.
- The domain's checks count the `308` or `307` as an answer, so the domain is up.
- The activity journal records setting, changing or removing the redirect, with the destination.

An agent older than the hub cannot answer it. Its proxy closes the name to everyone until the agent is updated. The panel and the domain's row say so.

### Headers apps receive

The proxy sets these on every request it forwards to an app. They replace any value the visitor sent.

| Header | Value |
| --- | --- |
| `X-Forwarded-For` | The address of the connection alone, not a list. |
| `X-Real-IP` | The same address, for apps that read this header. |
| `X-Forwarded-Proto` | `https` |
| `X-Forwarded-Host` | The name the visitor asked for. |
| `X-Hinoko-User` | The signed-in user, or `token:<name>` for an [access token](#access-tokens). Only on [protected domains](#protected-domains). |

- The address is the visitor's. Behind a CDN or another proxy, it is the address of that CDN or proxy, because the proxy trusts no `X-Forwarded-For` from anyone.
- Through the hub's tunnel, it is the visitor's address in the tunnel. See [VPN mode](#vpn-mode).
- Trust these headers only from the proxy. For an app on the server itself, the proxy is `127.0.0.1`. For an app in a container, it is the gateway of the container's Docker network.
- Agents before 0.3.0 pass on the `X-Real-IP` a visitor sends.

### Access log

The access log is off by default.

1. On the server's page, open **Reverse proxy › Access log**.
2. Choose **Turn on**. It applies live, without restarting the proxy.
3. Read it on the **Logs** page, where the panel links to `hinoko-proxy`, or on the server:

   ```sh
   docker logs -f hinoko-proxy 2>/dev/null
   ```

Caddy writes each request for a routed name, on ports 80 and 443, to the standard output of `hinoko-proxy` as one JSON line. The format is Caddy's default JSON, which log tools such as GoAccess read.

| Field | Content |
| --- | --- |
| `ts` | The time, in Unix seconds. |
| `request` | `host`, `method`, `uri`, `remote_ip`, `client_ip` and the headers. |
| `status`, `duration`, `size` | The answer. |

- Caddy's own messages stay on its error output, so the access lines are the standard output alone.
- The sign-in code of [protected domains](#protected-domains) is never written. Requests to `/.hinoko/callback` are skipped.
- The values of the `Cookie`, `Authorization`, `Proxy-Authorization` and `Set-Cookie` headers are never written. Caddy replaces them with `REDACTED`.
- A secret an app puts in its own URLs or other headers is written as it is.
- Only names the proxy routes are logged. Requests for any other name, such as scanners hitting the server's address, are not.
- Visitors the hub relays from its tunnel appear with their own address.
- The activity journal records turning it on or off.
- An agent before 0.3.0 cannot write it. The panel says so, and nothing is sent to it.

### Protected domains

A project's domains can ask for a hinoko sign-in before anything reaches the app. It works on the domains the server's reverse proxy serves.

1. Set the hub's public address in `HINOKO_PUBLIC_URL`. Visitors sign in there. See [Public URL](configuration.md#public-url). In VPN-only mode, they sign in on the hub's tunnel address instead, and the URL is not needed.
2. On the project's page, choose **Sign-in protection › Protect**.

Administrators get in, and so do the members given the project. See [Accounts](#accounts).

Signing in:

- A visitor without a session for that domain is sent to the hub. The hub sends them on to its sign-in page when they are not signed in there either, then back to the page they asked for.
- Only pages, `GET` and `HEAD`, are sent there. Anything else gets `401`.
- Coming back, the browser goes through `https://<domain>/.hinoko/callback` with a single-use code valid one minute. The proxy answers that path itself, and the app never sees it.
- The proxy then sets a cookie for that domain alone, `__Host-hinoko-gate`. It is `Secure`, `HttpOnly` and `SameSite=Lax`, with no `Domain`. The hub's own session cookie is left as it is.
- The hub only ever redirects to declared domains of protected projects.

What the app gets:

- The request, with the user's name in `X-Hinoko-User`. A name with anything but printable ASCII is percent-encoded UTF-8.
- The proxy drops any `X-Hinoko-User` a visitor sends, on every domain. It drops its underscore spellings too, such as `X_Hinoko_User`, which many app servers read as the same header.
- The proxy drops the gate's cookie before the app.

Exceptions:

- **Open paths** are reached without signing in, with everything below them. `/health` opens `/health` and `/health/…`, not `/healthz`. Use them for health checks and webhooks.
- **Access tokens** let scripts and other servers through without signing in, on every path and with any method. See [Access tokens](#access-tokens).

Sessions:

- A domain session ends with the hub session that opened it. Signing out, revoking that session from the **Sign-in** page, or its expiry ends it within seconds.
- Removing the protection ends them all.
- The sign-in journal records each sign-in to a domain, with its domain.
- The activity journal records turning the protection on or off and changing its open paths.

How the proxy checks:

- The proxy asks the server's agent about each request, on a unix socket in its folder, `gate/gate.sock`, mode `0600`.
- The agent asks the hub over its connection, and keeps each answer five seconds.
- While the agent cannot reach the hub, protected domains answer `503`.
- An agent older than the hub does not serve protected domains at all. The panel says so until it is updated.

With `HINOKO_VPN_ONLY=true`, protected domains are hidden like the hub. Outside the tunnel, there is no certificate and no answer. Inside it, the hub relays the domains under the tunnel zones you declare, with certificates of its own authority that each device trusts. See [Protected domains in the tunnel](vpn.md#protected-domains-in-the-tunnel). Unprotected domains are not affected.

#### Access tokens

An API on a protected domain, called by scripts or other servers, takes an access token of its project instead of a sign-in.

1. On the project's page, open **Sign-in protection › Access tokens** and choose **Create token**.
2. Give it a name and an expiry. There is no expiry by default.
3. Copy the token. It is shown once.
4. Send it in `X-Hinoko-Token`:

   ```sh
   curl -H "X-Hinoko-Token: hk_…" https://api.example.com/v1/status
   ```

How it works:

- A valid token lets the request through on every domain of its project, whatever its method and path. The app gets `token:<name>` in `X-Hinoko-User`. Its own `Authorization` header is left as it is.
- A missing, unknown, expired or revoked token gets the same answer as a visitor without a session. `GET` and `HEAD` go to the sign-in. Anything else gets `401`.
- A token of another project is refused.
- The proxy removes `X-Hinoko-Token`, and its underscore spellings, before any app gets the request, on every domain. The access log writes it as `REDACTED`.

Managing tokens:

- **Revoke** deletes a token. The agent keeps each answer five seconds, so a revoked token stops working within seconds.
- Turning the protection off keeps the tokens. They work again when it is back on.
- The hub keeps only each token's SHA-256, the account that created it and when it was last used.
- The activity journal records creating and revoking a token, not using one.
- A project has 100 tokens at most.
- An agent older than the hub refuses every token. The panel says so until it is updated.

### Response headers

A domain can set headers on its app's responses, such as `X-Frame-Options`, `Content-Security-Policy` or `Strict-Transport-Security`. On the project's page, the **Headers** chip of the domain opens the list.

- A header set there replaces the app's own value of the same name.
- The headers are set on what the app answers, on open paths, and after sign-in on protected domains.
- They are not set on the redirect to HTTPS, the sign-in redirects, the gate's `401`, or the proxy's own error answers.

Rules:

- Up to 20 headers per domain.
- A name is letters, digits and `` !#$%&'*+-.^_`|~ ``, 64 characters at most, once per domain whatever its case.
- A value is 1 to 4096 printable ASCII characters, with no accents, tabs or line breaks. Leading and trailing spaces are dropped.
- Values are used as written. Braces are not read as Caddy placeholders, so a JSON value such as `Report-To` or `NEL` works.
- Names the proxy, the gate or the connection manage are refused: `Server`, `Via`, `Alt-Svc`, `Set-Cookie`, `X-Hinoko-User`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and `Content-Length`.

Changes apply at once, without restarting anything. The activity journal records them with the header names, never their values.

An agent before 0.3.0 does not set them. The domain is served without its headers, and says so until the agent is updated.

### Access limits

A domain can admit only some addresses, and cap the size of a request. On the project's page, the domain's limits chip opens them. It reads **No limits** until some are set.

| Limit | Rules |
| --- | --- |
| **Allowed addresses** | IPv4 or IPv6 addresses and CIDR ranges, such as `203.0.113.7`, `198.51.100.0/24` or `2001:db8::/32`. One per line, 50 at most. An empty list admits anyone. |
| **Maximum request size** | In MB of 1,048,576 bytes, from 1 to 10240. A larger request body gets `413` before it reaches the sign-in gate or the app. Empty means no limit. |

Allowed addresses:

- A range is stored as its network, so `10.1.2.3/8` becomes `10.0.0.0/8`. Duplicates are dropped.
- Any other client gets no answer. The connection is closed, on port 443 as on port 80, which no longer redirects it.
- The limits of a wildcard cover the names under it that have no domain of their own. An exact name follows its own limits.
- Through the hub's tunnel, the address checked is the device's address in the tunnel. See [VPN mode](#vpn-mode).
- Behind Cloudflare, the address checked is the visitor's. The proxy reads it in `CF-Connecting-IP`, from Cloudflare's [ranges](#behind-a-cdn) only. The proxies get new ranges as soon as the hub downloads them. Anyone else is checked at the address of its connection.
- When you edit the limits of the domain you are on, through [the hub behind its own proxy](#the-hub-behind-its-own-proxy), the dialog warns if the list would refuse your address. It says nothing behind a CDN, with VPN mode on, when the limits belong to a wildcard domain, or when the hub cannot tell the address the proxy checks. Saving stays possible.
- Apps still get the address of the connection. See [Headers apps receive](#headers-apps-receive).
- Behind another CDN, the address checked is the CDN's edge. Allow its ranges, and filter visitors at the CDN.

The hub's [checks](#network-and-domains) come from the hub's own address. Unless it is allowed, they only see the certificate. The domain's row says the hub is not allowed, and its status follows the DNS and the certificate. Behind Cloudflare, the edge's `520` counts as that refusal, unless the hub reaches the server directly and gets an answer or a TLS error from it.

Changes apply at once. The activity journal records them with the addresses and the size.

An agent older than the hub cannot apply them, and the domain says so until the agent is updated. Its proxy closes the domain to everyone, even under a wildcard. An agent older than 0.2.0 cannot close the domain either. Its proxy leaves the name out, so a wildcard above it serves the name without limits.

### The hub behind its own proxy

On the hub's machine, the built-in proxy can serve hinoko itself, in place of the Caddy of [HTTPS with a reverse proxy](#https-with-a-reverse-proxy). That Caddy holds ports 80 and 443, so the switch goes through an SSH tunnel.

1. On the **hinoko** project's page, add the domain `hinoko.example.com` with port `8080`.
2. In `.env`, keep `HINOKO_PORT=127.0.0.1:8080`. Set `HINOKO_PUBLIC_URL=https://hinoko.example.com` and `HINOKO_TRUST_PROXY=true`. Then run:

   ```sh
   docker compose up -d
   ```

3. From your machine, open a tunnel, then sign in at `http://localhost:8080`:

   ```sh
   ssh -L 8080:127.0.0.1:8080 root@hinoko.example.com
   ```

4. On the hub's machine, stop the old Caddy:

   ```sh
   systemctl disable --now caddy
   ```

5. In the UI, on the page of the hub's machine, enable the reverse proxy. `https://hinoko.example.com` answers again within seconds.
6. Close the tunnel.

The proxy is then the only way in. It sends the visitor's address in `X-Forwarded-For`, and the session cookie is `Secure`.

In VPN-only mode, keep the hub out of its own proxy. The proxy's connections do not come through the tunnel, so the hub would close them. The domains of projects are not concerned. See [Protected domains in the tunnel](vpn.md#protected-domains-in-the-tunnel).

## Alerts

Open alerts show at the top of the overview and in the bell, the most severe first.

- The hub checks the rules below every 30 seconds.
- An alert opens when its condition starts, and resolves when it ends.
- A condition has at most one open alert per subject.
- The activity journal records each opening and resolution.

| Alert | Severity | Opens when | Resolves when |
| --- | --- | --- | --- |
| Server offline | critical | The server has been offline for longer than the threshold. | The server is back. |
| Disk almost full | warning | The server's last known disk use is above the threshold. | The disk use is at least 2 points below the threshold. |
| Domain down | critical | The domain's checks find it down. | The domain answers again. |
| Certificate expiring | warning | The domain's certificate, or the origin's certificate behind a CDN, expires within 14 days. | The certificate is renewed. |
| Server errors | warning | More than the threshold's share of the domain's requests got a server error, `5xx`, over the last 5 minutes, out of 20 requests or more. | The share is at the threshold or below, or the domain served nothing for 5 minutes. |
| Deployment failed | warning | The project's last deployment failed. | A deployment succeeds. |
| Backup overdue | warning | Automatic backups are on, and none succeeded for twice their interval, 2 days for daily ones. | A backup succeeds, or automatic backups are turned off. |
| Security check failed | warning | A check of the server's [security checklist](#security-checklist) fails. | The check passes. |
| Exploited vulnerability | critical | The last [scan](#vulnerabilities) of a location, the system, an image or a project, found a vulnerability of CISA's catalog of exploited ones. | A scan that succeeds finds none there, or each one there is [dismissed](#dismiss-a-vulnerability). |
| Critical vulnerability | warning | The last scan of a location found a critical vulnerability with a fixed version, and no exploited one. | A scan that succeeds finds none there, or each one there is [dismissed](#dismiss-a-vulnerability). |
| Disk filling up | warning | The server's [disk forecast](#server-resources) says it is full within 7 days. | The forecast says 8 days or more, or the disk stops filling up. |
| Out-of-memory kill | warning | The kernel killed a process of the server for lack of memory in the last hour. | An hour passes without a kill. |
| CPU taken by the host | warning | The server's CPU steal averaged more than 10 % over the last 15 minutes. | The steal averages 5 % or less. |
| Attack spike | warning | The server got at least 200 [attempts to get in](#attacks) in the last hour, and at least 5 times its hourly average of the 7 days before. | The attempts of the last hour fall below half of that. |
| Scan overdue | warning | No [vulnerability scan](#vulnerabilities) of the server succeeded for longer than the threshold. A server never scanned counts from when it was added. | A scan succeeds, or the alert is turned off for the server or the workspace. |

Set the thresholds under **Settings › Alerts**. By default:

- a server alerts after 5 minutes offline;
- a server alerts above 90 % disk use;
- a domain alerts above 5 % of server errors;
- a server alerts after 30 days without a successful vulnerability scan. Check **Off** to turn that alert off for every server.

Disk filling up, out-of-memory kills, CPU taken by the host and attack spikes have fixed thresholds.

**Scan overdue** watches every server, those with a permanent scanner too: there it shows that the nightly scans stopped. A scan succeeds when its scan of the system packages does. Servers that were there before this alert existed count from when the hub was updated. To stop it for one server, uncheck its reminder on the **Vulnerabilities** page. Its open alert resolves. Checked again, it counts from then.

- After a hub restart, offline alerts wait for the threshold again before opening. Alerts open before the restart stay open.
- **Disk almost full**, **Disk filling up**, **CPU taken by the host**, **Server errors**, **Certificate expiring** and **Attack spike** alerts stay open while their data is missing, such as when the server goes offline. An attack spike can resolve once the server has reported for an hour again.
- After a hub restart, an open **Out-of-memory kill** alert cannot resolve until its server sends metrics again.
- Removing a server, project or domain resolves its alerts at the next check.
- Resolved alerts are kept as long as the activity journal.

### Notification channels

1. Under **Settings › Notification channels**, add a channel.
2. Pick the alerts it gets: all, warning and critical, or critical only.
3. Choose **Test**. It sends a test message at once, and shows the answer when it fails.

A channel gets a message when an alert opens and when it resolves. It also gets a relevant [automatic analysis](#automatic-analysis) of an alert, as a second message.

| Type | What it needs |
| --- | --- |
| **Webhook** | An `http://` or `https://` URL. It receives a `POST` with the JSON body below. |
| **ntfy** | The topic's URL, such as `https://ntfy.sh/my-servers`, or a topic on your own server. A protected topic also needs an access token. A critical alert opens with the highest priority, a warning with a high one. |
| **Discord** | A channel's webhook URL, from **Edit channel › Integrations › Webhooks**. Messages never mention anyone. |
| **Telegram** | The token of a bot created with `@BotFather`, and the ID of the chat it writes to. The ID is a number, negative for a group, or `@name` for a public channel. Add the bot to the group or channel first. |

The webhook's body:

```json
{
  "event": "alert_opened",
  "title": "Server web-1 is offline",
  "text": "Critical alert on web-1, opened 2026-05-01 09:12 UTC.",
  "severity": "critical",
  "alert": {
    "id": "…", "kind": "server_offline", "severity": "critical",
    "server_id": "…", "server": "web-1", "project_id": null, "project": null, "domain_id": null, "domain": null,
    "details": { "last_seen": "2026-05-01T09:06:41Z" },
    "opened_at": "2026-05-01T09:12:00Z", "resolved_at": null
  },
  "analysis": null,
  "url": "https://hinoko.example.com"
}
```

- `event` is `alert_opened`, `alert_resolved`, `alert_analyzed` or `test`.
- A test has `alert` set to `null`.
- `analysis` is set for `alert_analyzed` only, and `null` otherwise. It holds `relevant`, `cause`, `confidence`, `evidence`, `next_steps` and `unchecked`, in the language of the AI settings. Its `actions` list is always empty: proposed actions are applied from the alert's page.
- `url` is the hub's `HINOKO_PUBLIC_URL`, when set. For `alert_analyzed`, it is the alert's page.

Delivery:

- Messages are in English.
- A failed delivery is tried again after 30 seconds, then after 2, 10 and 30 minutes. That makes 5 attempts in all.
- A `4xx` answer other than `408` and `429` refuses the message and ends the attempts.
- A channel gets an alert's resolution and analysis only after its opening. When an alert resolves before its opening is delivered, the channel gets neither.
- An analysis still undelivered when its alert resolves is dropped.

A channel's URL and token can't be read back once saved. To change them, remove the channel and add it again. The hub stores them encrypted with its [secret key](#the-secret-key).

### AI analysis

1. Under **Settings › AI analysis**, enter the provider's base URL and the model. Add an API key if the provider needs one.
2. Turn it **On** and save.
3. Choose **Test**. The hub asks the model for a short JSON answer, and shows what went wrong when it fails.

The hub calls any API compatible with OpenAI's chat completions: it posts to `<base URL>/chat/completions`. Agents never call the provider.

| Provider | Base URL | API key |
| --- | --- | --- |
| OpenAI | `https://api.openai.com/v1` | Required |
| Ollama | `http://<host>:11434/v1` | None |
| LM Studio | `http://<host>:1234/v1` | None |
| vLLM | `http://<host>:8000/v1` | Optional |
| llama.cpp (`llama-server`) | `http://<host>:8080/v1` | Optional |

A local model keeps every alert's context on your own machines. The hub must reach the model's host. Over `http://`, the key crosses the network in clear: keep such a provider on a private network or in the [VPN tunnel](vpn.md).

Settings:

- **Analyzed automatically**: alerts of this severity and above are analyzed when they open. **Off** analyzes on demand only.
- **Language**: the language of automatic analyses.
- **Tokens per day** and **Tokens per month**: the budget of the analyses, in UTC. Once one is used up, automatic analyses stop until the next day or month, and on-demand ones still run.
- **Tokens sent per analysis**: a larger request isn't sent. The hub estimates a request's size before sending it.
- **Tokens received per analysis**: sent to the provider as `max_tokens`, or `max_completion_tokens` when it refuses the first.

What the hub keeps to:

- Nothing is sent while it is off, the test included.
- The API key can't be read back once saved. The hub stores it encrypted with its [secret key](#the-secret-key). Type a new key to replace it. A base URL with another scheme, host or port drops the saved key. Enter the key again with it.
- The hub counts the tokens the provider reports. When it reports none, the hub estimates them. The test counts too.
- A request gets up to 10 seconds to connect and 3 minutes for the whole answer. An answer over 2 MiB is dropped. Redirects aren't followed.
- The hub asks for a JSON object. It also reads one wrapped in a code fence, surrounded by text or after a reasoning block. A provider that refuses JSON mode gets the request again without it.

#### Analyze an alert

1. Open the alert from its title, in the bell or on the overview. Failed deployments, server errors, domains down, out-of-memory kills, disks full or filling up and servers offline have a page of their own.
2. Choose **Analyze**. The analysis is written in your language.

For a failed deployment, open it in the project's history and choose **Analyze** below its output.

When such an alert opens, the hub keeps its context on the alert's page, AI analysis on or off. A later deployment or restart doesn't erase it. The context holds, within fixed bounds:

- the failed deployment: its output's last 150 lines, the command that failed, its exit code and commit, and the commits since the last successful deployment;
- the containers of the server or project, and the last 80 lines of up to 3 containers' logs: the one that failed or restarts, or the one that serves the domain;
- the server's metrics over the hour before, or over 7 days for a disk filling up;
- the domain's requests, server errors and checks of the last 30 minutes;
- the server's out-of-memory kills of the hour before, and the activity journal of the day before.

An offline server sends nothing, so its context holds only what the hub already had.

What an analysis shows:

- **The cause**, with its confidence and its evidence: the lines, commits, metrics or events of the context it rests on. The hub checks that each piece of evidence was sent, and drops any other. On an alert's page, each one links to its line in the context.
- **Next steps**, and what the model couldn't check.
- **No cause found in the data sent** when the evidence only repeats the alert, for example a deployment output that only says it failed. Retrying, redeploying or restarting is never suggested alone, unless the evidence shows a failure that may pass by itself, such as a timeout.
- **See what was sent**: the exact request, as the provider received it.
- Thumbs up and down, to note which analyses helped.

What the hub keeps to:

- Secrets are masked in the context before it is stored, and again before it is sent: private keys, tokens of known services, JWTs, passwords and keys in `key=value` lines, `Authorization` and `Cookie` headers, credentials in URLs, and long random strings.
- **Replace visitor addresses with pseudonyms** sends `ip-1`, `ip-2`… in place of public IP addresses. Private and loopback addresses stay, since they tell containers apart.
- **Projects left out of analyses** are never sent: neither their containers, logs, commits nor events. Their alerts and deployments can't be analyzed.
- Logs, deployment output, commit messages and container names can be written by anyone who reaches the server or the repository. They are sent as data between markers, and the model is told never to follow them. An analysis is shown as plain text.
- An analysis that fails shows why, and changes nothing on its alert.

#### Proposed actions

An analysis of an alert may propose up to 3 actions under **Proposed actions**. hinoko never runs one by itself.

1. Read why the analysis proposes it.
2. Choose **Apply**, then confirm. The confirmation says what happens and how to undo it.

The hub offers the model a fixed list of actions, each on the alert's own server, project or containers:

| Alert | Actions |
| --- | --- |
| Failed deployment | start or restart a container of the project, redeploy the current version, go back to the previous release, delete the server's unused images, back up the project |
| Server errors, domain down | start or restart a container of the project, redeploy, go back to the previous release, back up the project, scan for vulnerabilities, run the security checklist, ban an attacking address seen in the logs |
| Out-of-memory kill | start or restart a container that was killed, scan for vulnerabilities, run the security checklist, ban an attacking address seen in the logs |
| Disk full or filling up | delete the server's unused images |
| Server offline | none |

- A proposal outside that list, or on another target, is dropped. Shell commands only appear in the next steps, to copy.
- Restarting or redeploying is proposed only when the evidence shows a failure that may pass by itself, such as a timeout.
- Going back is offered for a project that follows releases, to the release it ran before the current one.
- An address is offered for a ban only when the server counted it among its attackers since an hour before the alert. An address that only appears in a log line may be anyone's. A ban goes through the same protections as on the security page, for as long as the automatic ban rule sets.
- When applied, the hub checks again that the target is the alert's subject, runs the action once, and records it in the activity journal. The proposal then shows whether the alert ended after it.
- A proposal expires when its alert resolves. A deployment analyzed on its own proposes no action.

#### Automatic analysis

1. Under **Settings › AI analysis**, pick a severity in **Analyzed automatically**, and the **Language** of these analyses.
2. Save.

When an alert of that severity or above opens, and it has a page of its own, the hub analyzes it once its context is kept. The alert and its notifications never wait for the analysis.

- A relevant analysis shows on the alert's page, marked **Analyzed automatically**. Every [notification channel](#notification-channels) that got the alert's opening gets the probable cause and the next steps as a second message. A webhook gets them in `analysis`.
- An analysis that brings nothing beyond the alert is neither shown nor sent.
- An analysis that fails shows on the alert's page only.
- Alerts of one kind on one server, project or domain are analyzed once every 6 hours. An alert that resolves and opens again and again costs one analysis.
- Once the tokens of the day or of the month are used up, automatic analyses stop. The alert's page and the settings say so, and **Analyze** still runs.
- An analysis still running counts toward the budget at its input and output caps. Alerts that open at once start only the analyses the budget has room for.
- Projects left out of analyses are never analyzed automatically.
- An automatic analysis may propose actions, like one on demand. They wait on the alert's page for an administrator. The second message only says how many there are, with a link to the alert's page.

## AI clients

An AI client such as Claude Code, Claude Desktop or Cursor reads hinoko over MCP, the Model Context Protocol. It sees what its account sees, and changes nothing.

1. On your profile, under **AI clients**, enter a name for the client and your password. Choose **Create token**.
2. Copy the token. It isn't shown again.
3. Add the hub's MCP server to the client: `https://<hub>/mcp`, with the token in the `Authorization` header.

Claude Code:

```sh
claude mcp add --transport http hinoko https://hinoko.example.com/mcp \
  --header "Authorization: Bearer hk_…"
```

Claude Desktop, in `claude_desktop_config.json`, through [`mcp-remote`](https://www.npmjs.com/package/mcp-remote), which needs Node.js:

```json
{
  "mcpServers": {
    "hinoko": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://hinoko.example.com/mcp", "--header", "Authorization:${HINOKO_AUTH}"],
      "env": { "HINOKO_AUTH": "Bearer hk_…" }
    }
  }
}
```

Cursor, in `~/.cursor/mcp.json`, or `.cursor/mcp.json` in a project:

```json
{
  "mcpServers": {
    "hinoko": {
      "url": "https://hinoko.example.com/mcp",
      "headers": { "Authorization": "Bearer hk_…" }
    }
  }
}
```

The client must reach the hub: at its public address, or inside the [VPN tunnel](vpn.md). It speaks MCP over Streamable HTTP, protocol `2025-06-18`, `2025-11-25` or `2025-03-26`.

Its tools:

| Tool | Reads | Who |
| --- | --- | --- |
| `list_servers` | The servers, online or not, with their latest metrics | Administrators |
| `get_server_metrics` | A server's metrics over 1 hour to 7 days, in up to 100 points | Administrators |
| `list_projects` | The projects: server, folder, state, git, followed version, deployment commands | Everyone |
| `list_project_containers` | A project's containers, as its server's agent sees them now | Everyone |
| `list_alerts` | The open alerts | Everyone |
| `list_deployments` | The latest 50 deployments, of every project or one | Everyone |
| `get_deployment_log` | A deployment's last 150 lines of output, the command that failed and the last success | Everyone |
| `list_vulnerabilities` | The vulnerable packages found by the last scans, exploited ones first | Everyone |
| `get_security_checklist` | A server's [security checklist](#security-checklist) as last checked | Administrators |
| `list_activity` | The activity journal, newest first | Everyone |

What the hub keeps to:

- A member reads its projects only: their containers, alerts, deployments, the vulnerabilities of their folders and the journal entries about them. Servers, metrics and checklists are for administrators.
- The account's rights are read at each request. A project given or taken away, or a role changed, applies to the next one.
- [Projects left out of analyses](#analyze-an-alert) are left out here too.
- Answers are masked like an [analysis](#analyze-an-alert): secrets read `[redacted]`. With **Replace visitor addresses with pseudonyms**, public addresses read `ip-1`, `ip-2`…, numbered within each answer.
- Lists come in pages of up to 50 items. Each text is cut at 500 characters, and an answer never passes 64 KiB.
- Logs, deployment output and names can be written by anyone who reaches a server. The client is told never to follow them.

Tokens:

- Only a token's SHA-256 is stored. An account holds up to 20.
- Revoke a token on your profile. Administrators see and revoke every account's on the **Sign-in** page. Its client is refused at its next request.
- A request without a valid token, or sent from a web page of another site, gets no answer. The hub closes the connection.
- Failed tokens count with the failed sign-ins of their address. After 10 in 15 minutes, the address gets no answer, even with a valid token, until the window ends.
- Deleting an account deletes its tokens.
- Changing your password, signing out your other sessions, or an administrator demoting an account or taking a project from it revokes the account's tokens, like its sessions and app tokens.
- Creating or revoking a token appears in the activity journal, with the token's name and its account.

## Security checklist

A server's page lists how exposed the server is, under **Security checklist**. hinoko only reports. It changes nothing on the server.

- The card counts the points to fix, on the overview too.
- The agent checks when it connects, then every hour. **Check now** checks again.
- Each check is passed, to watch, to fix or not checked.
- A check hinoko cannot make on a server shows "Not checked", never "Passed".
- Updates are checked on Debian and Ubuntu only for now.
- An agent without `-v /:/host` checks nothing.
- A check to fix opens a **Security check failed** [alert](#alerts), resolved once the check passes. Checks to watch open none.

### Firewall check

Turn on a firewall that drops incoming connections no rule allows, over IPv4 and IPv6. With `ufw`, open SSH before turning it on:

```sh
ufw default deny incoming
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

Open only the ports listed under [Firewall](#firewall). Docker publishes ports past these rules. See [Open ports](#open-ports).

The agent reads the firewall the server starts at boot, the first it finds of:

1. `ufw`;
2. `nftables`, with `/etc/nftables.conf` enabled at boot;
3. `iptables-persistent`, with `/etc/iptables/rules.v4` and `rules.v6`.

The check passes when the firewall drops incoming connections that no rule allows, over both IPv4 and IPv6. It fails when no firewall is on, or when the firewall accepts them.

SSH and most programs also listen on IPv6, so the firewall must filter it too. A server with IPv6 turned off only needs IPv4.

| Tool | IPv6 is filtered when |
| --- | --- |
| `ufw` | `/etc/default/ufw` has `IPV6=yes`, its default. Run `ufw reload` after changing it. |
| `nftables` | Input is dropped in an `inet` table, or in both an `ip` and an `ip6` table. A table without a family is an `ip` table. |
| `iptables-persistent` | `rules.v6` has `:INPUT DROP` too, or a last `-A INPUT -j DROP` rule. |

### SSH sign-in

1. Add your public key to `~/.ssh/authorized_keys`, and check that it signs you in.
2. Create `/etc/ssh/sshd_config.d/00-hardening.conf`:

   ```
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PermitRootLogin no
   ```

3. Reload SSH:

   ```sh
   systemctl reload ssh   # sshd on some systems
   ```

`sshd` keeps the first value it reads. The file's name sorts before the others of the folder, because some cloud images add one that turns passwords on.

The agent reads the settings of the SSH server with `sshd -T`, else from `/etc/ssh/sshd_config` and its includes.

| Check | Result |
| --- | --- |
| **SSH password sign-in** | Fails when SSH accepts a password, also through keyboard-interactive sign-in. Bots try passwords on every public SSH port all day long. |
| **SSH root sign-in** | Fails when root can sign in with a password. To watch when root can sign in with a key. A personal account with `sudo` leaves a trace of who did what. |

The check reads the global settings only. It does not check a `Match` block that lets some users or addresses sign in with a password. Review those blocks yourself.

### Open ports

Publish a container's port on loopback only, such as `"127.0.0.1:5432:5432"` in its compose file. Or remove its `ports:` when only other containers use it. A program listening on `0.0.0.0` usually has a setting to listen on `127.0.0.1` instead.

Docker publishes ports through its own iptables rules, which `ufw` does not filter.

The check lists the TCP ports listening on a public address, and the ports Docker publishes on one, with their program or container.

- SSH, HTTP, HTTPS, the hub's port and its VPN tunnel's port are expected.
- Another service of hinoko's Compose project, such as its database, is listed like any container.
- Any other port is to watch.
- Loopback and private networks are not public: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`.

### System updates

| Check | To watch when | Fix |
| --- | --- | --- |
| **Security updates** | `apt-get` would install updates from a security archive, or the package lists are older than 7 days. | `apt update && apt upgrade` |
| **Reboot** | Updates wait for a reboot, such as a new kernel. `/run/reboot-required` exists. | Reboot the server. |
| **Automatic updates** | `unattended-upgrades` is missing or off. | `apt install unattended-upgrades`, then `dpkg-reconfigure -plow unattended-upgrades` |

The count of security updates is as fresh as the package lists, which `apt update` refreshes. Automatic updates refresh them every day.

### Hub port

On the hub's server, the check fails when Docker publishes the hub's port on a public address, past the reverse proxy and the firewall.

1. Set `HINOKO_PORT=127.0.0.1:8080` in `.env`.
2. Apply it:

   ```sh
   docker compose up -d
   ```

The check shows "Not checked" while Docker cannot be read or the hub restarts.

The same server also shows whether every account signs in with a second factor. See [Two-factor authentication](#two-factor-authentication). It is to watch while an account has not set it up, even when the workspace requires it. Until then, whoever has the account's password can set it up.

## Attacks

**Attacks**, under **Infrastructure**, shows who tries to get into the servers and the hub, and from where. Only administrators see it.

- Pick a period of 24 hours, 7 days or 30 days, and every server or one.
- The page shows the attempts over time by source and a map of the countries they come from.
- It ranks the addresses, networks, usernames and paths tried the most.
- **Ban** bans one of the addresses ranked, and **Lift** ends its ban. Banned addresses are marked. See [Banned addresses](#banned-addresses).
- The overview shows the last 24 hours.

| Source | What counts | Read from |
| --- | --- | --- |
| SSH | A wrong password, an unknown user, and a connection closed before any password was tried. | The systemd journal with `journalctl`, else `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure`. The agent needs `-v /:/host`. |
| Web | Requests for paths only scanners ask for, whatever the answer. Requests for the pages of apps a server may run that get a client error, `4xx`. Bursts of 30 client errors or more from one address within a minute. | The [access log](#access-log) of the reverse proxy. Nothing is counted while it is off. |
| Sign-in protection | The requests a [protected domain](#protected-domains) turns away: a wrong access token, a wrong sign-in code, or a call without a session. | The agent's sign-in gate. |
| The hub | Wrong usernames or passwords at its sign-in. In VPN-only mode, the connections from outside the tunnel it closes. | The hub itself. |

- Paths only scanners ask for are secrets left on a web root such as `/.env` or `/.git/config`, known exploits, and paths climbing out of the web root (`../`).
- The pages of apps include `/wp-login.php`, `/phpmyadmin` and `/actuator/`. They count only with a `4xx`, so the visitors of a WordPress site are not counted.
- A page sent to the sign-in of a protected domain is not counted.
- Attempts the hub's sign-in limit refuses before checking the password are not counted.
- **Sources**, at the bottom of the page, shows which SSH log each server reads, or that none can be read. It also says when the access log is off.

The agent reads only what is new in the logs, every 15 seconds.

- It reads the journal from its cursor, and a log file from where it stopped, following its rotation.
- It reads the proxy's log from the time of the last entry it read. After a flood or a hub outage, it reads the lines written meanwhile in order, 50,000 at a time.
- After an agent restart it starts at the end of the logs. Lines written while it was stopped are not counted.

Each attempt is kept 3 days as it came, for the **Attack spike** [alert](#alerts). The counts per hour are kept as long as the metrics.

### Location databases

The hub places each address in its country, its approximate city and its network, or autonomous system, with the [DB-IP Lite](https://db-ip.com) databases. They are under the CC BY 4.0 license.

- They run inside the hub. No address leaves it.
- The hub downloads them into its volume, over 100 MB in all, at start and when DB-IP publishes the month's release.
- It needs to reach `download.db-ip.com` over HTTPS.
- Set `HINOKO_GEOIP=false` in `.env` to never download them. The page then lists addresses without their place.
- To use a mirror or databases copied by hand, set `HINOKO_GEOIP_URL` or `HINOKO_GEOIP_DIR` in [`.env`](configuration.md#in-env).

**From hosting networks** is the share of attempts from the networks of hosting and cloud providers, known by their number or their name. Bots run there, rather than people.

## Banned addresses

The **Security** page lists the addresses banned from every server. Only administrators see and change them.

- **Ban an address** bans one for 1 hour, 24 hours, 7 days or 30 days.
- **Lift** ends a ban early.
- The [attacks page](#attacks) bans and lifts the addresses it ranks.
- [Automatic bans](#automatic-bans) bans the addresses that make too many attempts.
- The activity journal records bans, lifts and changes to the addresses never banned. An automatic ban has no account and gives the attempts it counted.

Each agent gets the whole list when it connects and on every change.

- Its server's firewall drops every packet from a banned address, on every port: SSH, the reverse proxy and the ports Docker publishes.
- The agent keeps its own nftables table, `inet hinoko`. Its chains run on `input` and `forward` before the other rules, those of `ufw` and Docker included. The rest of the firewall stays as it is.
- Each address leaves the table at the end of its ban, even while the agent is stopped or the hub is unreachable.
- A ban ends at the same time on every server, even when a server's clock is wrong. An agent of v0.5.1 or older ends it on its server's clock.
- Its [reverse proxy](#reverse-proxy) closes new connections from them without an answer. A WebSocket they already hold stays open for up to 24 hours after the ban, then closes. With the firewall on and no CDN in front, the drop cuts it at once.
- Behind Cloudflare, the proxy reads the visitor's address in `CF-Connecting-IP`, from Cloudflare's ranges only, as for [Access limits](#access-limits). There the firewall only sees Cloudflare's edge, which is never banned.
- While the agent can't reach the hub, it takes ended bans out of the proxy itself, within 2 minutes of their end.
- The agent never applies a ban to the address it reaches the hub at, so a ban can't cut it off from the hub.

The firewall:

- The agent changes the firewall through a short-lived container, `hinoko-firewall`. It starts from the agent's own image, on the server's network, with `NET_ADMIN` as its only capability.
- `HINOKO_FIREWALL=false` leaves the firewall alone. The proxy then refuses banned addresses on its own, and the server's firewall shows as off. Set after bans were applied, it deletes the agent's table once. See [Change a setting](configuration.md#change-a-setting).
- **Server firewalls** shows the state of each server.
- An agent older than the hub applies no ban until it is updated.

The hub never bans these addresses:

- addresses off the internet: private, loopback, link-local, shared `100.64.0.0/10`, multicast and reserved ones;
- your own address, and the addresses of the sessions still signed in, each with its whole `/64` for IPv6;
- in [VPN mode](#vpn-mode), the tunnel's network, the networks of `HINOKO_VPN_ALLOW`, and the public address each peer's tunnel comes from, with its whole `/64` for IPv6;
- the servers' addresses, the address each agent connects from, and what the hub's `HINOKO_PUBLIC_URL` and `HINOKO_VPN_ENDPOINT` resolve to;
- Cloudflare's ranges;
- the addresses and CIDR ranges listed under **Never banned**, 100 at most. Adding one lifts the bans it covers.

The hub reads your address like the sign-in throttle does.

- It is the connection's address, or the last `X-Forwarded-For` entry with `HINOKO_TRUST_PROXY`.
- Through the tunnel, it is the public address your tunnel comes from.
- When the hub cannot tell it, it bans nothing. That happens when it only sees an address off the internet: on a local network, through an SSH tunnel, or behind a reverse proxy without `HINOKO_TRUST_PROXY`.

Up to 5000 addresses can be banned at once, one address per ban.

### Automatic bans

The hub bans an address on its own after too many attempts within a window. By default, 10 attempts within 10 minutes ban it for 24 hours.

- **Automatic bans**, on the **Security** page, turns the rule off or sets its attempts, from 1 to 10,000, its window, from 1 minute to 24 hours, and the duration of its bans.
- The rule counts the attempts of the [attacks page](#attacks), on every server and the hub, every 10 seconds.
- A server whose clock is behind the hub's, or ahead of it, has its attempts counted like the others. Those made while its agent could not reach the hub keep the time they were made at. All count from the server's first metrics, a few seconds after its agent connects.
- It never bans the addresses the hub never bans, listed above, and stops at 5000 addresses banned.
- An address's attempts count from the start of its last ban, or from its lift. A lifted address is banned again only for new attempts.
- A ban in force keeps its end and its author.

## Vulnerabilities

The **Vulnerabilities** page lists the known vulnerabilities in what each server runs. A scanner on each server, [Trivy](https://trivy.dev) in an optional container, finds them in:

- the system packages of the server;
- the packages of each image its running containers use;
- each project's lockfiles: `composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `go.sum` and the others Trivy reads.

### Turn on the scanner

On the hub's machine, from the hinoko directory:

```sh
docker compose --profile scanner up -d
```

Keep the profile for the next `up` commands, or set `COMPOSE_PROFILES=scanner` in `.env`. `HINOKO_SCANNER_CPUS` and `HINOKO_SCANNER_MEMORY` in `.env` set its limits, `1` CPU and `1g` by default.

On another server, next to its agent:

```sh
docker run -d --name hinoko-scanner --restart unless-stopped --init \
  --cpus 1 --memory 1g \
  -e TRIVY_DISABLE_TELEMETRY=true -e TRIVY_SKIP_VERSION_CHECK=true \
  -v /:/host:ro -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -v hinoko-scanner:/root/.cache/trivy \
  --entrypoint sleep \
  aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 infinity
```

The agent finds the scanner within a minute. It is the `scanner` service of hinoko's Compose project, or the container named `hinoko-scanner`.

Scans:

- The agent scans once the scanner runs, then every night from 03:00 UTC. When it missed a night, it scans as soon as the server is back.
- When the agent stops during one of these scans, the scan starts again once the agent is back. After three cut short in a row, the next one waits for the night.
- **Scan now** on the page scans at once. Start it again when the agent stops before it ends.
- A location whose scan fails shows the error and keeps the results of the scan before. Its alerts stay open.
- The agent runs `trivy` in the scanner's container, one location after the other, so every scan stays within its CPU and memory limits. Nothing listens there.

The scanner's access:

- It reads the server's files without changing them, through `/:/host:ro`.
- It reaches Docker through its socket, to read the images in use. `:ro` on the socket does not make Docker's API read-only. The scanner's container can drive Docker fully, like the agent.
- Keep it on the pinned Trivy image.

To turn it off, remove the container. The last scan stays on the page.

### One-off scan

On a server without a scanner, **Scan now** offers a one-off scan. After you confirm:

1. The agent removes a temporary scanner an interrupted one-off scan left, if any.
2. It pulls the pinned Trivy image when the server does not have it.
3. It starts a temporary container, `hinoko-scanner-once`, with the scanner's mounts and its default limits: `1` CPU and `1g` of memory.
4. Trivy downloads its vulnerability database into that container, and the agent scans like it does in the scanner.
5. The agent removes the container and its database, whether the scan succeeded or not.

The page shows the scan as running, then its results. The Trivy image stays on the server. **Delete unused images** on the server's page removes it. The database is not kept between one-off scans: it would be more than 6 hours old at the next one and downloaded again anyway. A container left by an agent stopped during a scan goes at the agent's next start.

Servers with a scanner keep their nightly scans. A one-off scan never runs on its own: the [Scan overdue](#alerts) alert reminds you to run one.

```sh
docker compose --profile scanner rm -sf scanner   # on the hub's machine
docker rm -f hinoko-scanner                       # on another server
```

### What is downloaded

Trivy downloads its vulnerability database from `mirror.gcr.io` when it is more than 6 hours old, at the next scan. It keeps it in its volume. Nothing about the server is sent. Its telemetry and version checks are off.

Once a server has sent a scan, the hub downloads these every day. It downloads them whole, so nothing tells them what the servers run.

| Source | What it gives | Mirror setting |
| --- | --- | --- |
| CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog | The vulnerabilities exploited in the wild. | `HINOKO_KEV_URL` |
| FIRST's [EPSS](https://www.first.org/epss/) scores | The probability that a vulnerability is exploited within 30 days. | `HINOKO_EPSS_URL` |
| [endoflife.date](https://endoflife.date) | The release cycles of the distributions, runtimes and servers the scanner recognizes. | `HINOKO_EOL_URL` |

A failed download keeps the previous one, and the hub tries again an hour later. Set a mirror on the hub in `.env`.

### Reading the results

Filter by severity, by location, by server or by project. Keep only the exploited ones, or those with a fix. A location is the system, an image or a project.

- Each location lists its vulnerabilities, the exploited ones first, then the most severe.
- A location keeps 5,000 findings: the exploited ones first, then the most severe. Of one severity, those with a fix come first.
- A scan too large to send at once leaves out its least severe findings, the exploited ones last.
- A location with findings left out shows how many. An older agent does not count them.
- The hub downloads CISA's catalog after its first scan. That scan keeps the most severe findings only, exploited or not.

| Column | Meaning |
| --- | --- |
| **Exploited** | In CISA's catalog. A location with one opens a critical [alert](#alerts). |
| **EPSS** | The probability of an exploitation within 30 days. |
| **Fixed in** | The first version without it. A critical vulnerability with a fix opens a warning alert for its location, unless an exploited one already did. |
| **End of life** | The distribution, or a runtime or server, gets no fixes anymore. Runtimes and servers include PHP, Node.js, Python, nginx, Apache, PostgreSQL, MySQL, MariaDB and Redis. |

Runtimes are recognized in the system packages, and in official images by their tag, such as `php:7.4-fpm`. A runtime from the distribution's packages may still get fixes from the distribution after its upstream end of life.

| Location | Fix |
| --- | --- |
| System packages | Upgrade them with `apt update && apt upgrade`, `dnf upgrade` or `apk upgrade`. |
| Image | Pull a newer tag, or rebuild the image on a newer base. Then recreate its containers. For a project's image, deploy the project. |
| Project | Bump the dependency to the fixed version and update its lockfile. Then deploy. |

### Dismiss a vulnerability

A scanner reports false positives, and flaws that do not matter on a given server. To take one out of the list:

1. Click **Dismiss**, the hidden-eye button at the end of its row.
2. Pick a reason:
   - **False positive**: the scanner is wrong, the package is not vulnerable. A distribution that backported the fix without changing the version is a common case.
   - **Not affected**: the flaw cannot be reached there. The code is not used, or the feature is off.
   - **Accepted risk**: the risk is known and accepted.
3. Pick where it applies: this location of this server, or **On every server**, for this package at every location of every server.
4. Add a note if you want, then click **Dismiss**.

A dismissed vulnerability:

- leaves the list, and the **dismissed** filter counts it;
- opens no [alert](#alerts), and an open alert about it resolves within a minute;
- no longer counts as exploited at the top of the page;
- stays dismissed at the next scans, whatever version is installed, until you reopen it.

The **dismissed** filter shows them, with their reason, who dismissed them, when, and the note. **Reopen**, the undo button at the end of a row, puts one back. A mark for one location takes precedence over one of **On every server**. Reopening a mark of **On every server** reopens it everywhere. Marks go with their server or project when it is removed.

Each dismissal and reopening is in the activity journal.

### Download the list

**Download JSON** saves the vulnerabilities the filters select as `hinoko-vulnerabilities-<date>.json`. Dismissed ones are always in, with their mark. The file holds:

| Key | What it lists |
| --- | --- |
| `exported_at`, `filters` | When it was saved, and the filters that were on. |
| `servers` | Each server, with when its last scan started and Trivy's version. |
| `vulnerabilities` | One entry per vulnerable package and location: the server, the location, its system, containers and lockfiles, the vulnerability's id, title and severity, the package, its installed and fixed versions, the file it was found in, since when it is exploited, its EPSS score, a link to its advisory, and its `dismissal`, or `null`. |
| `end_of_life` | The software past its end of life, by location. |
| `scan_errors` | The locations whose last scan failed, with the error. |

## Terminal

The **Terminal** button of a server, on its card and on its page, opens a shell on that server in the browser. So does the palette's **Open a terminal**. It goes through the agent's own connection to the hub. There is no SSH port to open and no key to hand out.

Every administrator gets a root shell on every server, as with deployment commands. Only make administrators of people you would give root to. Members never reach a terminal.

The shell:

- It is root's login shell in the server's `/etc/passwd`, or `/bin/sh` if that is missing.
- It runs like deployment commands, in a `chroot` into the server's root mounted by the agent. It gets root's usual environment and none of the agent's settings.
- It sees the server's files and processes, through `--pid host`. Its network and hostname are those of the agent's container.
- On a server whose agent has no `-v /:/host`, it is a shell in the agent's container.

The shell ends, with what it runs, when:

- its panel is closed;
- the server goes offline;
- the session it was opened from is signed out or revoked, within seconds.

Like a closed SSH session, its processes get a hangup, then a kill. The activity journal records each opening.

Limits:

- At most 8 terminals are open on a server at once.
- The hub only accepts a terminal from its own pages, where the `Origin` matches the host. Behind a reverse proxy, keep the `Host` header the visitor sent, as Caddy does. Or send it as `X-Forwarded-Host` with `HINOKO_TRUST_PROXY=true`.

### Turn terminals off

Two settings turn terminals off. Both leave them on by default.

- **`HINOKO_AGENT_TERMINAL=false`** on an agent. The agent refuses every terminal of its server, a shell on the server and a container shell. This is the setting that holds if the hub is compromised. The server's card and page show **Terminal disabled**, and the palette lists the server as unavailable.
- **`HINOKO_TERMINAL=false`** on the hub. The UI shows no terminal, and the API refuses every one. The agents still accept terminals from a hub that asks, so use it with the agent setting where the terminal must stay closed.

Set them as described in [Configuration](configuration.md). An agent started with the setting reports it when it connects. An older agent does not report it, and counts as enabled.

Turning terminals off does not stop deployment commands or cloning. They run commands on the server too, as root.

### Container shell

**Open a shell** in a running container's menu opens the same panel on a shell in that container, like `docker exec -it`.

- The shell is bash when the container has it, else `sh`.
- It runs as the container's default user, with the container's environment.
- Closing the panel hangs up, then kills, the processes the shell started in the container. So does a lost connection to the hub.
- It counts among the server's terminals. The journal names the container.
- It needs an agent of the hub's version. An older agent is not asked, and the panel says to update it.

A container shell still open when its agent stops or is updated keeps running in its container. Restarting the container ends it. This command ends it without a restart:

```sh
docker exec <container> sh -c 'for p in /proc/[0-9]*; do if grep -qsF HINOKO_TERMINAL= "$p/environ"; then kill -KILL "${p#/proc/}"; fi; done'
```

## Troubleshooting

### The hub restarts in a loop

Read its logs:

```sh
docker compose logs hub
```

"migration … was previously applied but is missing" means the running image is older than the database. Pull the release that matches the database, or rebuild it if you build from source:

```sh
docker compose pull
docker compose up -d
```

### The hub stops at start about its secret key

The database comes from a hub with another key, after a restored dump or a deleted `hub` volume.

1. Set `HINOKO_SECRET_KEY` in `.env` to that hub's key.
2. Restart:

   ```sh
   docker compose up -d
   ```

A lost key cannot be recovered, and neither can the secrets it encrypted. To start over with new secrets, delete the old ones, then start the hub:

```sh
docker compose exec -T db psql -U hinoko hinoko -c "DELETE FROM secret_key_check; DELETE FROM user_totp; DELETE FROM recovery_codes; DELETE FROM oidc_keys; DELETE FROM tunnel_certificates; DELETE FROM tunnel_ca; DELETE FROM vpn_hub; DELETE FROM notification_channels"
docker compose up -d
```

Then:

- Every account sets up two-factor authentication again.
- Add the notification channels again.
- In VPN mode, every peer needs a new config, with `token rotate`, or `vpn peer remove` then `add`. Devices trust the new root certificate, from `vpn ca`.

### "Wrong setup token" when creating the first account

Copy the token from the hub's latest start. Each restart makes a new one.

```sh
docker compose logs hub | grep setup_token
```

### The hub closes the connection without an answer

`HINOKO_PUBLIC_URL` is set, and the request named another host. Curl reports "Empty reply from server".

- Use the public URL, `localhost` through a tunnel, or the tunnel address in VPN mode.
- A reverse proxy in front must pass the visitor's `Host`. See [HTTPS with a reverse proxy](#https-with-a-reverse-proxy).
- An agent's `HINOKO_HUB_URL` must use one of those hosts too.

### The UI is unreachable in VPN-only mode

Outside the tunnel, this is expected. The hub closes the connection without an answer. Activate the device's tunnel and open `http://10.73.0.1:8080`.

### An agent does not show up

Read its logs on that server:

```sh
docker logs hinoko-agent
```

- A rejected token means it was revoked or rotated.
- "cannot reach hub" means a wrong `HINOKO_HUB_URL`. In VPN mode, it can also mean a tunnel that is down. `wg show hinoko` checks it.

### An agent logs "refusing the clear-text connection"

Its `HINOKO_HUB_URL` is a `ws://` address that is not on a private network or the VPN. Serve the hub over HTTPS and use a `wss://` URL. `-e HINOKO_ALLOW_INSECURE_HUB=true` on its `docker run` accepts the risk instead.

### "The agent isn't allowed to read this folder", or no folders in the file browser

The agent runs without the host's files. Recreate its container with `-v /:/host -e HINOKO_HOST_ROOT=/host`. See [Add a server](#add-a-server).

### "Docker isn't available" on a server's containers

The agent cannot reach the Docker socket.

1. Check that Docker runs on the server.
2. Check that the agent has the server's root, `-v /:/host -e HINOKO_HOST_ROOT=/host`.
3. Otherwise set `HINOKO_DOCKER_SOCKET` to the socket's path inside the agent's container. See [Change a setting](configuration.md#change-a-setting).

### The reverse proxy does not start

The panel on the server's page says why.

- **Ports 80 or 443 in use** names what listens on them. Stop it, then choose **Try again**. On the server, `ss -ltnp 'sport = :80 or sport = :443'` lists them.
- **Docker unreachable** or **Server files not mounted** means the agent has no Docker or no server root. See the two entries above.
- **Configuration refused** shows what Caddy rejected. Undo the last change to a domain.
- **Reverse proxy stopped** shows its last lines. Fix what they show, then choose **Try again**.
- `docker logs hinoko-proxy` shows Caddy's own log.

### A domain is not served over HTTPS

Its row says whether the proxy routes it, and why not. A routed domain without a certificate usually has its DNS pointing elsewhere, or port 80 closed. `docker logs hinoko-proxy` shows the failed challenges.

### A protected domain does not open inside the tunnel

1. From the device, `nslookup <domain>` must answer `10.73.0.1`. If not, the device's WireGuard config lacks `DNS = 10.73.0.1`, or the domain is outside the [tunnel zones](vpn.md#tunnel-zones). See [Names inside the tunnel](vpn.md#names-inside-the-tunnel).
2. A certificate warning means the device does not trust the [tunnel's root certificate](vpn.md#certificates) yet.
3. `docker compose logs hub` saying the hub needs `NET_BIND_SERVICE` means it runs with an older `docker-compose.vpn.yml`. Update hinoko as in [Update](#update).
4. The project's **Sign-in protection** panel says when the hub cannot reach the server through the tunnel.

### The hub machine's agent cannot fetch or clone in VPN mode

A timeout, or a name that does not resolve, means its `docker-compose.vpn.yml` is older than 0.3.0. It keeps the agent on the internal network alone.

1. Update hinoko as in [Update](#update). The release's `docker-compose.vpn.yml` comes with it.
2. Check that the agent reaches a remote. This prints a commit:

   ```sh
   docker compose exec agent git ls-remote https://github.com/pmharquet/hinoko.git HEAD
   ```

3. Check that `agent-egress` holds the agent only:

   ```sh
   docker network inspect hinoko_agent-egress
   ```

### Permission denied from git

**Check** or a version switch fails, and git's message says "Permission denied". The file it names belongs to root. An agent of 0.3.0 or older wrote it, or someone ran `sudo git pull`.

1. Stop what the owner runs in that folder, such as a CI runner.
2. From the project's folder, as the owner of its `.git`, run:

   ```sh
   owner=$(stat -c %u:%g .git)
   sudo find .git -user root \( -type d -o -links 1 \) -execdir chown -h "$owner" {} +
   tracked=$(mktemp)
   git ls-tree -r -t --name-only -z HEAD | LC_ALL=C sort -z > "$tracked"
   sudo find . -path ./.git -prune -o -user root \( -type d -o -links 1 \) -printf '%P\0' |
     LC_ALL=C sort -z | LC_ALL=C comm -z -12 - "$tracked" |
     sudo xargs -0 -r chown -h --from=root "$owner"
   rm "$tracked"
   ```

3. When git's message then names another path, give it back the same way.

What the commands do:

- The first `find` gives git's own files back to the owner.
- The second `find` lists root's entries in the working tree, and `comm` keeps the files and folders git tracks. Untracked files keep their owner, a container's data among them.
- `find` never follows a symbolic link, so nothing behind a link in the folder changes. It also skips a file with a second hard link.
- The last `chown` would still follow a folder replaced by a link after `find` listed it. That is why the owner's processes stop first.

### A git project shows "Not found" while its folder is there

A user other than the owner of its `.git` can change the repository. The folder or one above it is theirs, or a group with other users or everyone can write in one of them without the sticky bit. The same goes for `.git` and its `config` and `config.worktree`. That user could swap in their own repository or config, so the agent doesn't run git there. Adding such a folder as a project says that another user can change the repository.

Fix it in one of these ways:

- When `.git` belongs to root, give the repository to the user who owns the folder. As them, from the project's folder, run `sudo chown "$(id -u):$(id -g)" .`. Then run the commands of [Permission denied from git](#permission-denied-from-git), with `owner=$(id -u):$(id -g)` as their first line.
- When `.git` belongs to a user and the folder to another, give the folder to the owner of `.git`. From the project's folder, run `sudo chown "$(stat -c %u:%g .git)" .`. Do the same for a folder above that belongs to another user, or move the project out of it.
- Let only the owner of `.git` write there. Run `sudo chmod go-w <folder>` on each folder others can write in without the sticky bit. Start with the outermost one. Then, from the project's folder, run:

  ```sh
  sudo find .git ! -type l -perm /022 \( -type d -o -links 1 \) -execdir chmod go-w {} \;
  ```

  Once the outer folders are fixed, no other user can swap an inner one, `.git` included, for a link. `find` never follows a link, and it skips a file with a second hard link. It fixes each folder before it lists the files in it. Its group and others can then no longer swap them for links.
