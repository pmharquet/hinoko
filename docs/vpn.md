# VPN mode

Optional, off by default. The hub runs a WireGuard interface (`hinoko0`, kernel module, driven with `ip` and `wg`); servers and your own devices reach it through the tunnel instead of a public port. With `HINOKO_VPN_ONLY=true`, the hub is not reachable at all from outside the tunnel.

Step-by-step setup and getting each config onto a server, a laptop or a phone: [production guide](production.md#vpn-mode).

## Requirements

- A Linux kernel with WireGuard on the hub machine (5.6 or later, or `modprobe wireguard`; Docker Desktop has it).
- One **UDP** port open to the internet, `51820` by default.
- The hub container gets the `NET_ADMIN` capability, to manage the interface, and `NET_BIND_SERVICE`, for its resolver (port 53) and relay (port 443) on its tunnel address; no other: that is why VPN mode lives in its own compose file, `docker-compose.vpn.yml`. Use it for every command (or set `COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml` in `.env`).

## How it works

- `HINOKO_VPN_ENDPOINT` is the public `host:port` of the UDP port, written into every peer config. `HINOKO_VPN_ADDRESS` (`10.73.0.1/24`) is the hub's tunnel address; peers get the other addresses of that subnet, so keep it once peers are enrolled. A tunnel on a public IPv4 range needs `HINOKO_ALLOW_INSECURE_HUB=true` on its agents, which otherwise refuse the tunnel's `ws://` address. Private ranges are 10/8, 172.16/12, 192.168/16 and 100.64/10.
- Every peer gets a `/32` address and routes only the hub's address through the tunnel. Its config is printed once; the hub keeps only its public key.
- **Servers** get their config from `token create` / `token rotate`, and their agent connects to `ws://10.73.0.1:8080/api/agent` (plain `ws://` is fine: WireGuard encrypts the traffic).
- **Devices** (laptop, phone) get theirs from `vpn peer add`, then open `http://10.73.0.1:8080`. Their config also says `DNS = 10.73.0.1`: while the tunnel is up, the hub resolves names for them, passing every question on to its container's resolver but those of the [protected domains](#protected-domains-in-the-tunnel) it relays. A config issued by an older hub lacks that line: add it by hand under `Address`. Servers keep their own resolver.
- The bundled local agent reaches the hub over an internal Docker network (`local-agent`), not the tunnel: issue its token with `--no-vpn`. A second network, `agent-egress`, a plain bridge with only the agent on it, gives it a way out (DNS and default route), so it fetches and clones projects and its terminal and deployment commands have network access, as on any other server. The hub is not on `agent-egress`, so `hub` still resolves to its `local-agent` address, and nothing listens on that network. No Docker or Compose version requirement applies.
- Peers added or removed by the CLI are applied by the running hub within 5 s, and all of them again at each start.
- The UI shows *VPN on* (or *VPN only*) in the overview footer and, on each server's card, *Tunnel up* or *Tunnel down* (a handshake in the last 3 minutes).

## Tunnel only

With `HINOKO_VPN_ONLY=true`, the hub closes every connection (UI, API, agents) whose source address is not in the tunnel subnet, except loopback and the networks in `HINOKO_VPN_ALLOW`. The VPN compose file sets that to `HINOKO_VPN_LOCAL_SUBNET` (`10.199.73.0/29`), the bundled agent's network; keep it in the list if you change it. `agent-egress` stays out of the list: the agent connects to the hub over `local-agent`, so the hub never sees a connection from it.

The connection is dropped right after it is accepted, before anything is read or written: the port gives away no status, banner or product name. The check is on the TCP peer address, so a reverse proxy in front of the hub would have to reach it through an allowed network. By default, `HINOKO_PORT` publishes the hub's port on `127.0.0.1` only, so the hub does not listen on the public interface.

## Protected domains in the tunnel

With `HINOKO_VPN_ONLY=true`, the domains of a project under [sign-in protection](production.md#protected-domains) are closed outside the tunnel like the hub, and open inside it:

- The hub's resolver answers their names with the hub's tunnel address, and the hub relays the HTTPS connections it gets there (port 443) to the reverse proxy of the project's server: through the tunnel, at the server's peer address, or for the hub's own machine, whose agent is not a peer, through its container's gateway. It reads only the name asked for in the TLS hello: the traffic stays encrypted from the browser to the proxy. The proxy learns the visitor's address from a PROXY protocol header, which it reads from the hub's address alone.
- The server's proxy serves those names to the connections the hub relays and to no one else: no certificate, no answer, like a name it does not serve. A server that has no peer, other than the hub's own machine, keeps them closed, and so does an agent older than the hub; the project's panel says so.
- Visitors sign in on the hub's tunnel address (`http://10.73.0.1:8080`), not `HINOKO_PUBLIC_URL`, which is not needed.
- Only HTTPS is relayed: open `https://<domain>`.
- On the hub's own machine, the hub's Docker network must be able to reach port 443 of the host: a host firewall that drops it closes those domains.
- Only names under the [tunnel zones](#tunnel-zones) are resolved, relayed and given a certificate. Any other domain stays closed, even inside the tunnel.
- The domain checks go through the relay and verify the certificate against the root below.

### Certificates

Let's Encrypt would have to reach those names, and publishes every certificate it issues in public logs: the hub has its own certificate authority instead. It makes an ECDSA root, valid two years, once the [tunnel zones](#tunnel-zones) are set, and a certificate of 90 days for each name, renewed 30 days before its end. The root may only sign server certificates, for names under the zones: it carries them as Name Constraints, which devices check. Its key is kept in the database, encrypted with the hub's [secret key](production.md#back-up-and-restore) like the WireGuard key. A database backup and that key together can make certificates for names under the zones that devices trusting the root accept. Keep them apart, and both safe.

The hub makes a new root 90 days before the end of the current one, and when the zones change. The proxies get certificates of the new root within the hour, and each device installs it again. The **Tunnel zones** panel shows the date of the next one.

Each device that opens protected domains trusts that root. Download it from the **Tunnel zones** panel of **Network & domains**, or from a shell:

```sh
docker compose run --rm -T hub vpn ca > hinoko-tunnel.crt
```

Then install it as a trusted root certificate authority:

- **Windows**: open the file, *Install Certificate*, *Local Machine*, then *Place all certificates in the following store*: *Trusted Root Certification Authorities*.
- **macOS**: open the file to add it to the *System* keychain, then in Keychain Access open it and set *When using this certificate* to *Always Trust*.
- **Linux** (Debian, Ubuntu): `sudo cp hinoko-tunnel.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`.
- **iPhone, iPad**: open the file and install the profile from *Settings*, then turn on full trust in *Settings* → *General* → *About* → *Certificate Trust Settings*.
- **Android**: *Settings* → *Security* → *Encryption & credentials* → *Install a certificate* → *CA certificate*.
- **Firefox** keeps its own list: *Settings* → *Privacy & Security* → *View Certificates* → *Authorities* → *Import*, and tick *Trust this CA to identify websites*.

### Tunnel zones

The zones are the domains you own, such as `example.com`. The tunnel's root vouches only for them and the names under them, so a device that trusts it trusts nothing else. Until a zone is set, protected domains stay closed inside the tunnel and there is no root to download.

1. Open **Network & domains**. The **Tunnel zones** panel is there in tunnel-only mode.
2. Add each domain your protected domains are under: `example.com` covers `example.com`, `app.example.com` and `*.apps.example.com`.
3. Download the root from the panel and install it on each device, as described in [Certificates](#certificates).

A zone is a domain name you can own: not a public suffix such as `com`, `co.uk` or `github.io`, not a wildcard and not an address. The tunnel takes 20 zones at most. Adding or removing one makes a new root: install it again on each device.

A protected domain outside the zones gets no certificate, the hub's resolver passes its name on like any other, and the relay closes connections for it. The project's **Sign-in protection** panel lists such domains. Without that check, anyone who can add a domain to a project, or who holds the root's key, could have the devices of the tunnel trust the hub for any site.

### Upgrading from 0.3

Hubs up to 0.3 made a root with no zones, valid ten years, that vouched for any name. The upgrade deletes it with the certificates it signed: protected domains stay closed inside the tunnel until you set the zones.

1. Set the [tunnel zones](#tunnel-zones).
2. Install the new root on each device.
3. Remove the old root from each device. Both are named *hinoko tunnel*: the old one is valid ten years and has no Name Constraints. A database backup made before the upgrade still holds its key.

## Turning it off

Switch the agents back to the public URL, then start the stack without the VPN file (`docker compose up -d`) and close the UDP port. The hub then ignores the stored peers. Peers, the hub key, the tunnel zones and the tunnel's certificate authority stay in the database (`vpn_peers`, `vpn_hub`, `settings`, `tunnel_ca`) for when it is turned on again.
