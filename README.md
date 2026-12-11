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

The UI only shows real data: an unreachable hub shows an error with a retry, and while no agent has registered the overview explains how to add one. Projects and activity are not served by the hub yet and show as coming soon.

## Run with Docker

For a production install (HTTPS, firewall, other servers, VPN configs, updates, backups), follow [docs/production.md](docs/production.md).

```sh
cp .env.example .env
docker compose up -d --build db hub
docker compose run --rm hub token create local   # prints the token once
# put it in .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
```

Open http://localhost:8080. The compose file starts Postgres, the hub and an agent for the local machine. Until a token is set the `agent` container keeps retrying and the hub rejects it. On first visit the UI asks you to create the admin account; setup is only possible while no account exists.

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

### VPN mode (optional)

Off by default. When on, the hub runs a WireGuard interface (`hinoko0`, kernel module, driven with `ip` and `wg`) and agents on other networks reach it through the tunnel instead of the public port. Optionally the hub refuses anything that does not come through the tunnel.

Requirements on the hub machine: a Linux kernel with WireGuard (5.6+, or `modprobe wireguard`; Docker Desktop has it), and one **UDP** port open to the internet, `51820` by default. The hub container gets the `NET_ADMIN` capability (and no other); that is why VPN mode lives in its own compose file.

1. In `.env`, set `HINOKO_VPN_ENDPOINT` to the public `host:port` of that UDP port (e.g. `hinoko.example.com:51820`). Optionally change `HINOKO_VPN_LISTEN_PORT` and `HINOKO_VPN_ADDRESS` (the hub's tunnel address, `10.73.0.1/24`: peers get the other addresses of that subnet; keep it once peers are enrolled).
2. Start the stack with the VPN file, and use it for every later command too:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.vpn.yml up -d --build
   docker compose -f docker-compose.yml -f docker-compose.vpn.yml run --rm hub token create production-02
   ```

   In VPN mode `token create` (and `token rotate`) also allocates the server a tunnel address and prints a ready-to-use WireGuard config, once (only its public key is stored). `token revoke` removes the peer as well. The bundled local agent reaches the hub over an internal Docker network instead, so issue its token with `token create local --no-vpn`.
3. On that server, install `wireguard-tools` and save the printed config (from `[Interface]` to `PersistentKeepalive = 25`) as `/etc/wireguard/hinoko.conf`, readable by root only (`chmod 600`), then run `systemctl enable --now wg-quick@hinoko`; `wg show hinoko` should list a recent handshake. Only the hub's tunnel address is routed through the tunnel. Then run the agent against the hub's tunnel address (the container's port `8080`, whatever `HINOKO_PORT` is):

   ```sh
   docker run -d --name hinoko-agent --restart unless-stopped --pid host \
     -e HINOKO_HUB_URL=ws://10.73.0.1:8080/api/agent \
     -e HINOKO_AGENT_TOKEN=<token> \
     hinoko-agent
   ```

   WireGuard already encrypts the traffic, so plain `ws://` is fine inside the tunnel.
4. To reach the UI through the tunnel from a laptop or phone, add it as a device peer. The command prints only the config on stdout (explanations go to stderr), so write it straight to a file; `-T` keeps the two streams apart:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.vpn.yml run --rm -T hub vpn peer add laptop > laptop.conf
   ```

   - **Laptop** (Windows, macOS, Linux): copy `laptop.conf` to it (e.g. `scp`), then in the WireGuard app choose *Import tunnel(s) from file* and *Activate*; on Linux use `wg-quick up ./laptop.conf`.
   - **Phone**: show the config as a QR code on the hub (`qrencode -t ansiutf8 < phone.conf`, package `qrencode`) and scan it from the WireGuard app (*+* > *Scan from QR code*).
   - Then open `http://10.73.0.1:8080` (the hub's tunnel address) and delete the `.conf` file: it holds the device's private key, which the hub does not keep.
   - **Lost config**: it cannot be shown again. Remove the peer and add it again for a device; for a server, `token rotate <server>` issues a new token and a new config.

   | Command | Effect |
   | --- | --- |
   | `vpn peer add <name>` | allocate an address, print the device's config once |
   | `vpn peer remove <name>` | remove a device; its tunnel stops within seconds |
   | `vpn peer list` | every peer, servers included, with its address |

Peers added or removed by the CLI are applied by the running hub within 5 s, and all of them are applied again at each start. The UI shows *VPN actif* in the overview footer and, on each server, whether its tunnel is up (a handshake in the last 3 minutes).

**Tunnel only.** With `HINOKO_VPN_ONLY=true` the hub closes, without any answer, every connection (UI, API, agents) whose source address is not in the tunnel subnet, except loopback and the networks in `HINOKO_VPN_ALLOW` (the VPN compose file sets it to `HINOKO_VPN_LOCAL_SUBNET`, `10.199.73.0/29`, the internal network of the bundled local agent; keep that network in the list if you set it). The connection is dropped right after it is accepted, before anything is read or written, so the port gives away no status, banner or product name. The check is on the TCP peer address: a reverse proxy in front of the hub would have to reach it through an allowed network. To stop listening on the public interface altogether, also publish the HTTP port on loopback only with `HINOKO_PORT=127.0.0.1:8080`.

**Turning it off.** Start the stack without `-f docker-compose.vpn.yml` (`docker compose up -d`). The hub then runs without the interface, ignores the stored peers and listens as before; switch the agents back to the public URL first. Peers and the hub key stay in the database (`vpn_peers`, `vpn_hub`) for when it is turned on again; close the UDP port.

## Develop

Requirements: Docker (Rust stable and Node 22 only to run the checks below locally).

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

Everything runs in Docker with live reload; no image is rebuilt on code changes:

- `hub` and `agent` run `cargo run` in a Rust image. A change in their crate is synced into the container, which restarts and rebuilds incrementally (about 4 s from save to the agent being back). Cargo's target dir is kept in a volume per service, so only the first start compiles everything.
- The agent reports as server `dev`, with a token rotated at each start.
- A change in `crates/protocol` also regenerates the TypeScript types in `web/src/api/types`.
- `web` runs Vite on http://localhost:5173 with hot module reload; it proxies `/api` to the hub.

A change to `Cargo.lock` or `web/package-lock.json` rebuilds the matching image. Ctrl+C stops the stack; `docker compose up -d --build` goes back to the production images.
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
| `HINOKO_SECURE_COOKIE` | hub | `false`; set `true` behind HTTPS so the session cookie is `Secure` |
| `HINOKO_HUB_URL` | agent | required |
| `HINOKO_SERVER_NAME` | agent | informational (the token names the server) |
| `RUST_LOG` | both | `info` |
| `HINOKO_VPN` | hub | `false`; `true` runs the WireGuard interface (set by `docker-compose.vpn.yml`) |
| `HINOKO_VPN_LISTEN_PORT` | hub | `51820` (UDP) |
| `HINOKO_VPN_ADDRESS` | hub | `10.73.0.1/24`, the hub's tunnel address and the peers' subnet |
| `HINOKO_VPN_ENDPOINT` | hub CLI | public `host:port` written into peer configs |
| `HINOKO_VPN_ONLY` | hub | `false`; `true` closes connections from outside the tunnel without answering |
| `HINOKO_VPN_ALLOW` | hub | extra CIDRs let through in VPN-only mode, comma-separated |
| `HINOKO_VPN_LOCAL_SUBNET` | `docker-compose.vpn.yml` | `10.199.73.0/29`, network between the hub and the bundled agent |

## Security status

The web UI and `/api/*` require a login (accounts in Postgres, Argon2id password hashes, HTTP-only `SameSite=Strict` session cookie, only the SHA-256 of the session token stored). Over HTTPS, set `HINOKO_SECURE_COOKIE=true`. There is no login rate limiting yet, so put the hub behind a reverse proxy before exposing it to the internet. Agents authenticate with one revocable token per server. The optional [VPN mode](#vpn-mode-optional) keeps the hub off the public internet. In that mode the hub's WireGuard private key is stored in Postgres, like everything else the hub needs, so treat database backups as secrets.
