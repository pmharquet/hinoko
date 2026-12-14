# VPN mode

VPN mode is optional and off by default. The hub runs a WireGuard interface, and servers and your own devices reach the hub through the tunnel instead of a public port. With `HINOKO_VPN_ONLY=true`, the hub is not reachable at all from outside the tunnel.

To set it up and get each config onto a server, a laptop or a phone, follow [VPN mode in the production guide](production.md#vpn-mode).

## Requirements

- A Linux kernel with WireGuard on the hub's machine: 5.6 or later, or `modprobe wireguard`. Docker Desktop has it.
- One UDP port open to the internet, `51820` by default.
- The VPN compose file, `docker-compose.vpn.yml`, for every command. Set it once in `.env`:

  ```
  COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml
  ```

The VPN compose file gives the hub two capabilities and no other. `NET_ADMIN` manages the interface. `NET_BIND_SERVICE` opens the resolver on port 53 and the relay on port 443 of its tunnel address. That is why VPN mode lives in its own compose file.

## How it works

The interface is `hinoko0`, a kernel WireGuard interface driven with `ip` and `wg`.

| Setting | Role |
| --- | --- |
| `HINOKO_VPN_ENDPOINT` | The public `host:port` of the UDP port, written into every peer's config. |
| `HINOKO_VPN_ADDRESS` | The hub's tunnel address, `10.73.0.1/24` by default. Peers get the other addresses of that subnet, so keep it once peers are enrolled. |

Peers:

- Every peer gets a `/32` address and routes only the hub's address through the tunnel.
- Its config is printed once. The hub keeps only its public key.
- **Servers** get their config from `token create` or `token rotate`. Their agent connects to `ws://10.73.0.1:8080/api/agent`. Plain `ws://` is fine there, because WireGuard encrypts the traffic.
- **Devices** such as a laptop or a phone get theirs from `vpn peer add`, then open `http://10.73.0.1:8080`.
- Peers added or removed by the command line apply to the running hub within 5 seconds, and all of them again at each start.

A tunnel on a public IPv4 range needs `HINOKO_ALLOW_INSECURE_HUB=true` on its agents. Otherwise they refuse the tunnel's `ws://` address. The private ranges are `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `100.64.0.0/10`.

### Names inside the tunnel

A device's config says `DNS = 10.73.0.1`. While the tunnel is up, the hub resolves names for the device. It passes every question on to its container's resolver, except the names of the [protected domains](#protected-domains-in-the-tunnel) it relays.

A config issued by an older hub lacks that line. Add it by hand under `Address`. Servers keep their own resolver.

### The bundled agent

The agent on the hub's machine reaches the hub over an internal Docker network, `local-agent`, not through the tunnel. Issue its token with `--no-vpn`.

A second network, `agent-egress`, is a plain bridge with only the agent on it. It gives the agent its way out: DNS and the default route. The agent fetches and clones projects, and its terminal and deployment commands have network access, as on any other server.

The hub is not on `agent-egress`, so `hub` still resolves to its `local-agent` address. Nothing listens on that network. No Docker or Compose version requirement applies.

### In the UI

- The overview's footer shows **VPN on**, or **VPN only**.
- Each server's card shows **Tunnel up** or **Tunnel down**. A tunnel is up when it had a handshake in the last 3 minutes.

## Tunnel only

With `HINOKO_VPN_ONLY=true`, the hub closes every connection to the UI, the API and the agent endpoint unless its source address is:

- in the tunnel's subnet;
- loopback;
- in a network of `HINOKO_VPN_ALLOW`.

The VPN compose file sets `HINOKO_VPN_ALLOW` to `HINOKO_VPN_LOCAL_SUBNET`, `10.199.73.0/29`, the bundled agent's network. Keep it in the list if you change it. `agent-egress` stays out of the list. The agent connects to the hub over `local-agent`, so the hub never sees a connection from `agent-egress`.

The hub drops the connection right after it accepts it, before reading or writing anything. The port gives away no status, banner or product name.

The check is on the TCP peer address. A reverse proxy in front of the hub would have to reach it through an allowed network. By default, `HINOKO_PORT` publishes the hub's port on `127.0.0.1` only, so the hub does not listen on the public interface.

## Protected domains in the tunnel

With `HINOKO_VPN_ONLY=true`, the domains of a project under [sign-in protection](production.md#protected-domains) are closed outside the tunnel, like the hub. Inside it, they open.

To open them from a device:

1. Set the [tunnel zones](#tunnel-zones).
2. Install the tunnel's [root certificate](#certificates) on the device.
3. Activate the device's tunnel and open `https://<domain>`. Only HTTPS is relayed.
4. Sign in when asked. The sign-in page is on the hub's tunnel address, `http://10.73.0.1:8080`, so `HINOKO_PUBLIC_URL` is not needed.

How it works:

- The hub's resolver answers their names with the hub's tunnel address.
- The hub relays the HTTPS connections it gets there, on port 443, to the reverse proxy of the project's server. It goes through the tunnel, to the server's peer address. For the hub's own machine, whose agent is not a peer, it goes through its container's gateway.
- The hub reads only the name asked for in the TLS hello. The traffic stays encrypted from the browser to the proxy.
- The proxy learns the visitor's address from a PROXY protocol header, which it reads from the hub's address alone.
- The server's proxy serves those names only to the connections the hub relays. Anyone else gets no certificate and no answer, as for a name it does not serve.
- Only names under the tunnel zones are resolved, relayed and given a certificate. Any other domain stays closed, even inside the tunnel.
- The domain checks go through the relay and verify the certificate against the tunnel's root.

These domains stay closed:

- on a server that has no peer, other than the hub's own machine;
- on a server whose agent is older than the hub;
- on the hub's own machine, when a host firewall keeps the hub's Docker network from port 443 of the host.

The project's panel says so in the first two cases.

### Certificates

Let's Encrypt would have to reach those names, and it publishes every certificate it issues in public logs. The hub has its own certificate authority instead.

Download the root certificate from the **Tunnel zones** panel of **Network & domains**, or from a shell:

```sh
docker compose run --rm -T hub vpn ca > hinoko-tunnel.crt
```

Then install it on each device that opens protected domains, as a trusted root certificate authority:

| Device | Steps |
| --- | --- |
| Windows | Open the file, choose **Install Certificate** and **Local Machine**. Then choose **Place all certificates in the following store** and pick **Trusted Root Certification Authorities**. |
| macOS | Open the file to add it to the **System** keychain. In Keychain Access, open it and set **When using this certificate** to **Always Trust**. |
| Linux, Debian or Ubuntu | `sudo cp hinoko-tunnel.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates` |
| iPhone, iPad | Open the file and install the profile from **Settings**. Then turn on full trust in **Settings › General › About › Certificate Trust Settings**. |
| Android | **Settings › Security › Encryption & credentials › Install a certificate › CA certificate** |
| Firefox | Firefox keeps its own list. **Settings › Privacy & Security › View Certificates › Authorities › Import**, then tick **Trust this CA to identify websites**. |

The authority:

- The root is an ECDSA key, valid two years. The hub makes it once the [tunnel zones](#tunnel-zones) are set.
- Each name gets a certificate of 90 days, renewed 30 days before its end.
- The root may only sign server certificates for names under the zones. It carries them as Name Constraints, which devices check.
- The hub makes a new root 90 days before the end of the current one, and when the zones change. The proxies get certificates of the new root within the hour. Install it again on each device. The **Tunnel zones** panel shows the date of the next one.

The root's key is kept in the database, encrypted with the hub's [secret key](production.md#back-up-and-restore) like the WireGuard key. A database backup and that key together can make certificates that the devices trusting the root accept, for any name under the zones. Keep them apart, and both safe.

### Tunnel zones

The zones are the domains you own, such as `example.com`. The tunnel's root vouches only for them and the names under them, so a device that trusts it trusts nothing else. Until a zone is set, protected domains stay closed inside the tunnel and there is no root to download.

1. Open **Network & domains**. The **Tunnel zones** panel is there in tunnel-only mode.
2. Add each domain your protected domains are under. `example.com` covers `example.com`, `app.example.com` and `*.apps.example.com`.
3. Download the root from the panel and install it on each device. See [Certificates](#certificates).

Rules:

- A zone is a domain name you can own. Public suffixes such as `com`, `co.uk` or `github.io`, wildcards and addresses are refused.
- The tunnel takes 20 zones at most.
- Adding or removing a zone makes a new root. Install it again on each device.

A protected domain outside the zones gets no certificate. The hub's resolver passes its name on like any other, and the relay closes the connections for it. The project's **Sign-in protection** panel lists such domains. Without this limit, anyone who can add a domain to a project, or who holds the root's key, could make the tunnel's devices trust the hub for any site.

### Upgrading from 0.3

Hubs up to 0.3 made a root with no zones, valid ten years, that vouched for any name. The upgrade deletes it with the certificates it signed. Protected domains stay closed inside the tunnel until you set the zones.

1. Set the [tunnel zones](#tunnel-zones).
2. Install the new root on each device.
3. Remove the old root from each device. Both are named **hinoko tunnel**. The old one is valid ten years and has no Name Constraints.

A database backup made before the upgrade still holds the old root's key.

## Turning it off

1. Switch the agents back to the hub's public URL.
2. Start the stack without the VPN file. Remove `docker-compose.vpn.yml` from `COMPOSE_FILE` in `.env`, then run:

   ```sh
   docker compose up -d
   ```

3. Close the UDP port.

The hub then ignores the stored peers. The peers, the hub's key, the tunnel zones and the tunnel's certificate authority stay in the database, in `vpn_peers`, `vpn_hub`, `settings` and `tunnel_ca`. They serve again when VPN mode is turned back on.
