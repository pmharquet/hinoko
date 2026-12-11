# VPN mode

Optional, off by default. The hub runs a WireGuard interface (`hinoko0`, kernel module, driven with `ip` and `wg`); servers and your own devices reach it through the tunnel instead of a public port. With `HINOKO_VPN_ONLY=true`, the hub is not reachable at all from outside the tunnel.

Step-by-step setup and getting each config onto a server, a laptop or a phone: [production guide](production.md#vpn-mode).

## Requirements

- A Linux kernel with WireGuard on the hub machine (5.6 or later, or `modprobe wireguard`; Docker Desktop has it).
- One **UDP** port open to the internet, `51820` by default.
- The hub container gets the `NET_ADMIN` capability, and no other: that is why VPN mode lives in its own compose file, `docker-compose.vpn.yml`. Use it for every command (or set `COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml` in `.env`).

## How it works

- `HINOKO_VPN_ENDPOINT` is the public `host:port` of the UDP port, written into every peer config. `HINOKO_VPN_ADDRESS` (`10.73.0.1/24`) is the hub's tunnel address; peers get the other addresses of that subnet, so keep it once peers are enrolled.
- Every peer gets a `/32` address and routes only the hub's address through the tunnel. Its config is printed once; the hub keeps only its public key.
- **Servers** get their config from `token create` / `token rotate`, and their agent connects to `ws://10.73.0.1:8080/api/agent` (plain `ws://` is fine: WireGuard encrypts the traffic).
- **Devices** (laptop, phone) get theirs from `vpn peer add`, then open `http://10.73.0.1:8080`.
- The bundled local agent reaches the hub over an internal Docker network, not the tunnel: issue its token with `--no-vpn`.
- Peers added or removed by the CLI are applied by the running hub within 5 s, and all of them again at each start.
- The UI shows *VPN actif* in the overview footer and, on each server, whether its tunnel is up (a handshake in the last 3 minutes).

## Tunnel only

With `HINOKO_VPN_ONLY=true`, the hub closes every connection (UI, API, agents) whose source address is not in the tunnel subnet, except loopback and the networks in `HINOKO_VPN_ALLOW`. The VPN compose file sets that to `HINOKO_VPN_LOCAL_SUBNET` (`10.199.73.0/29`), the bundled agent's network; keep it in the list if you change it.

The connection is dropped right after it is accepted, before anything is read or written: the port gives away no status, banner or product name. The check is on the TCP peer address, so a reverse proxy in front of the hub would have to reach it through an allowed network. To stop listening on the public interface altogether, also set `HINOKO_PORT=127.0.0.1:8080`.

## Turning it off

Switch the agents back to the public URL, then start the stack without the VPN file (`docker compose up -d`) and close the UDP port. The hub then ignores the stored peers. Peers and the hub key stay in the database (`vpn_peers`, `vpn_hub`) for when it is turned on again.
