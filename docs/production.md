# Running hinoko in production

This guide installs hinoko on a Linux server (a VPS for instance), puts it behind HTTPS, connects other servers, and covers updates and backups. Every setting is listed in [Configuration](configuration.md).

## How it fits together

- **The hub machine** runs three containers with Docker Compose: Postgres, the hub (web UI, API and agent endpoint on port `8080`) and an agent that watches this machine. They restart on their own after a crash or a reboot.
- **Every other server** runs only the agent container. The agent opens the connection to the hub (WebSocket), so monitored servers need no inbound port.
- The hub keeps 8 days of metrics. It applies its database migrations at start, so an update is a pull of the new images and a restart.
- Two ways to expose the hub, pick one:
  - **Public HTTPS** (below): the UI and the agents reach the hub through a TLS reverse proxy on port `443`.
  - **VPN only** ([VPN mode](#vpn-mode)): the hub is reachable only through its WireGuard tunnel; only a UDP port is open.

## Requirements

- A Linux server with Docker Engine and the Compose plugin (`docker compose version`). Nothing is compiled on the server: it pulls the release's images (amd64 and arm64) from GitHub's container registry. [Verify the images](#verify-the-images) shows how to check their signature. To build them from source instead, see [Build from source](#build-from-source).
- For public HTTPS: a domain name pointing to the server (e.g. `hinoko.example.com`).
- For VPN mode: a kernel with WireGuard (5.6 or later, the case of current distributions).

## Install

Install the latest stable release, tagged `vX.Y.Z` (see the repository's Releases page):

```sh
git clone https://github.com/pmharquet/hinoko.git
cd hinoko
git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"   # the latest release
cp .env.example .env
```

Edit `.env`:

| Setting | Value in production |
| --- | --- |
| `POSTGRES_PASSWORD` | a long random password, e.g. the output of `openssl rand -hex 24`; set it before the first start, the database is created with it |
| `HINOKO_SECURE_COOKIE` | leave it empty. The session cookie is then only sent over TLS once `HINOKO_PUBLIC_URL` is `https`, and named `__Host-hinoko_session`, which no other subdomain can set. Turning it on signs everyone out once |
| `HINOKO_PORT` | `127.0.0.1:8080`, the default. Only the reverse proxy on this machine reaches the hub |
| `HINOKO_TRUST_PROXY` | `true` behind the reverse proxy, so failed sign-ins are limited per visitor rather than all counted as the proxy's; leave `false` for VPN only |
| `HINOKO_PUBLIC_URL` | `https://hinoko.example.com`, the hub's public address. The hub closes requests for any other host without an answer, except loopback, Compose service names such as `hub` and, in VPN mode, its tunnel address. The session cookie becomes `Secure`. Visitors of [protected domains](#protected-domains) sign in there, and the apps that [sign in with hinoko](oidc.md) use it as issuer |
| `HINOKO_SERVER_NAME` | informational name of this machine's agent |
| `HINOKO_SECRET_KEY` | leave it empty. The hub makes its secret key in its `hub` volume on first start. [Keep a copy of it](#back-up-and-restore) |

Start the database and the hub, issue the token of this machine's agent, then start everything:

```sh
docker compose up -d db hub
docker compose run --rm hub token create local   # prints the token once
# put it in .env as HINOKO_AGENT_TOKEN, then:
docker compose up -d
docker compose ps                                   # db, hub and agent: running
```

## HTTPS with a reverse proxy

Any reverse proxy that forwards WebSockets works. With [Caddy](https://caddyserver.com/docs/install), which gets and renews the certificate on its own, the whole configuration (`/etc/caddy/Caddyfile`) is:

```
hinoko.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Caddy sends the visitor's address in `X-Forwarded-For`, which the hub reads with `HINOKO_TRUST_PROXY=true`: after 10 failed sign-ins in 15 minutes, an address gets `429 Too Many Requests` until the window ends. Caddy also keeps the `Host` the visitor asked for. Another proxy must do the same, for example `proxy_set_header Host $host` with nginx, or send it as `X-Forwarded-Host`. Otherwise the hub closes the requests.

Then `systemctl reload caddy`. Read the setup token in the hub's logs, open `https://hinoko.example.com` and create the admin account with it:

```sh
docker compose logs hub | grep setup_token
```

The token works once, and only while no account exists. Each restart of the hub makes a new one.

The hub adds security headers to every response. The `Content-Security-Policy` only allows its own scripts and keeps the hub out of frames with `frame-ancestors 'none'`. `X-Frame-Options: DENY` does the same for old browsers. `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` are sent too. A page of an app on a sibling subdomain cannot embed the hub. `Strict-Transport-Security` is sent for one year, without subdomains, when `HINOKO_PUBLIC_URL` starts with `https://`. A hub reached over plain HTTP never pins a browser to HTTPS.

Once hinoko runs, its own [reverse proxy](#reverse-proxy) can take over from this Caddy: see [The hub behind its own proxy](#the-hub-behind-its-own-proxy).

## Firewall

Only open what the chosen setup needs (with `ufw` for instance):

| Port | When |
| --- | --- |
| `22/tcp` | SSH, to administer the server |
| `80/tcp`, `443/tcp` | public HTTPS, on the hub's machine and on every server running the [reverse proxy](#reverse-proxy) (`80` is used by Caddy to get the certificates) |
| `51820/udp` | VPN mode (or `HINOKO_VPN_LISTEN_PORT`) |

Never open `8080`: with `HINOKO_PORT=127.0.0.1:8080`, the default, it only listens on the machine itself. Note that Docker publishes ports through its own iptables rules, which `ufw` does not filter: binding the port to `127.0.0.1` is what keeps it private. An `.env` copied from hinoko 0.3.0 or older holds `HINOKO_PORT=8080`, which publishes the port on every interface. Change it to `127.0.0.1:8080`.

## Add a server

On the **Servers** page, **Add a server** asks for the name shown in the UI, then shows the server's token once, with the commands to run on that server (and its WireGuard config in VPN mode), and waits for its agent to connect. A server whose agent has not connected yet stays listed as waiting, where you can issue a new token or cancel it.

The CLI does the same on the hub's machine:

```sh
docker compose run --rm hub token create web-02
```

On the server to monitor, Docker is enough, with no clone: run the agent image of the release the hub runs (`vX.Y.Z`, the tag checked out on the hub; the UI fills it in) with the token. Use `wss://` and your domain with public HTTPS. An agent refuses a clear-text `ws://` URL to a public address, so the UI gives no command until the hub is served over HTTPS:

```sh
docker run -d --name hinoko-agent --restart unless-stopped --pid host \
  -v /:/host -e HINOKO_HOST_ROOT=/host \
  -e HINOKO_HUB_URL=wss://hinoko.example.com/api/agent \
  -e HINOKO_AGENT_TOKEN=<token> \
  ghcr.io/pmharquet/hinoko-agent:vX.Y.Z
```

The server appears in the UI within seconds. `-v /:/host` gives the agent the server's files for [projects](#projects); leave it (and `HINOKO_HOST_ROOT`) out on a server that should only be monitored.

A server's **…** menu, on its page, renames it (nothing changes on the server), issues a new token (the agent is cut off until it restarts with it) or removes it: hinoko forgets its metrics and projects and disconnects the agent, but leaves the server itself alone (`docker rm -f hinoko-agent` there stops the agent). From a shell, `token list`, `token revoke <server>` and `token rotate <server>` do the same (see [Configuration](configuration.md#tokens)). Renewing or removing `local` cuts off the hub machine's own agent until `HINOKO_AGENT_TOKEN` in `.env` holds its new token.

## Server resources

A server's page charts its CPU, memory and network, and also:

- **Load**: the load average over 1 minute. A full bar is a load equal to the number of cores.
- **Steal**: the share of CPU time the hypervisor gave to other machines. A high steal on a VPS means a crowded host.
- **I/O wait**: the share of CPU time spent idle, waiting for the disk.
- **Swap**: the share of the swap in use. A server without swap says so.

The agent reads them from the host's `/proc` with every sample. An agent older than the hub sends none: its charts say to update it.

Below the chart, **Disk** gives:

- the forecast: when the root disk is full, at the trend of the last 7 days (a least-squares fit of its hourly use). It needs a day of samples, and says the disk is not filling up when its use is flat or falling.
- the inodes of the root file system in use. Some file systems (btrfs) have no fixed number of inodes, so none are shown.
- what Docker takes: images, containers, volumes and build cache, with their count and what `docker system prune` could reclaim.

The agent sends the inodes and Docker's figures when it connects, then every hour.

**Out-of-memory kills** lists the processes the kernel killed for lack of memory in the last 7 days. The agent follows the kernel's kill counter. It names the process and its container from the kernel log, which it reads with `journalctl -k` on the host: this needs `-v /:/host` and systemd's journal. Otherwise a kill in a container is named after the container, from Docker's events, and any other kill shows as an unknown process.

### Usage by project

A server's page shows what each project uses:

- stacked charts of CPU and memory by project over 1 hour, 24 hours or 7 days, to read each project's share and its peaks;
- the memory and the disk split between the projects, with the free space;
- a table of each project's CPU, memory, network, disk I/O and disk, sorted by any column.

A project's page charts the CPU, memory and network of each of its containers.

A container belongs to the project whose folder Compose started it from (its `com.docker.compose.project.working_dir` label). The built-in hinoko project also owns the containers of hinoko's own Compose project. **Other containers** are those of no project. **System** is what the server uses beyond its containers, such as its kernel and services. CPU counts in shares of the whole server, so the groups add up to the server's chart.

Every minute, the agent lists the running containers and reads each one's figures from Docker, one quick `one-shot` call per container: 31 calls a minute for 30 containers. A container without a network of its own has no traffic of its own, and the table marks it. On the host's network (`network_mode: host`), its traffic counts in the system's. On another container's (`network_mode: service:…` or `container:…`, such as behind a VPN sidecar), it counts in that container's. With `network_mode: none`, it has none. Traffic between two containers on the same Docker network counts for both of them. That traffic never reaches the server's network interfaces. The projects' traffic can then exceed the server's. The system's network then reads 0.

A container's memory includes the file cache it uses often, like `docker stats`. The server's used memory leaves out the cache it can free. Containers with a large cache, such as databases, can then add up to more than the server's memory. The system's memory then reads 0.

Every hour, with the disk report, the agent measures each project's folder, like `du -sx`, for 30 seconds at most per folder. It splits Docker's images and volumes between the projects whose containers use them, stopped ones included. An image or a volume several projects use is split evenly between them. Unused images and the build cache count in the system. After `docker compose down`, a project's volumes count in **Other containers** until it starts again. It measures the folders one after another.

The hub keeps this history as long as the metrics.

## Projects

A project is a folder on one of the servers, usually a git repository. From the **Servers** or **Projects** page, **Add a project** either picks a folder already on the server, in a file browser, or clones a repository URL into a folder of the server. The server's agent then reports the project's branch, last commit, uncommitted changes and stack. A commit, checkout or fetch shows within 15 seconds. A file edited on the server without git shows as an uncommitted change within 5 minutes.

A folder without git (files copied by hand, a Compose stack…) is a project too, without versions: its card and page say "Folder without git" and show its stack, and it has no **Version** section, commits or remote, nor fetches. Domains, the reverse proxy, sign-in protection, deployment commands, containers and backups work as for a repository. Adding one needs an agent of hinoko 0.3.0 or later; the dialog says when the server's agent is older. The server's root `/` can only be added as a git repository: backing it up, restoring or deploying it would touch the whole server. A folder that gains a `.git` (`git init`, a clone moved in) becomes a git project at the agent's next scan, and back again when it loses it; its settings stay.

The agent does the work on its server, through the host's root mounted at `/host` (`-v /:/host` and `HINOKO_HOST_ROOT=/host`, already set for the hub machine's agent in `docker-compose.yml`):

- it runs as root in its container, so it can read every folder and repository;
- it runs git as the owner of the repository, or for a clone as the owner of the folder it goes into. git gets that user's home, so their SSH keys, config and known hosts apply. Every file git writes belongs to that user, a clone included. An agent of 0.3.0 or older ran git as root. [Troubleshooting](#troubleshooting) shows how to repair the files it left. git runs as root only on a repository root owns, in a folder no other user can rename. That folder and every folder above it must be root's, with write access for root alone or the sticky bit, like `/tmp`. Root's git config can't widen this with `safe.directory`. When the agent can't read the owner, it doesn't run git. git is the server's own, run in a `chroot` into the mounted root like deployment commands. A git older than 2.15 is not used. The agent's own git runs instead, as on a server without git, and the owner's SSH keys no longer apply. The agent reads the version once, so after a git upgrade restart the agent. On a server without git, the agent's own git runs as that user, without their SSH keys;
- it clones and fetches over HTTPS or SSH without prompting: public repositories work as is; for a private one, use a URL the owner can already fetch (an SSH key of that user on the server, or a token in an HTTPS URL; hinoko never shows the credentials of a remote URL);
- over SSH, it accepts the key of a host it hasn't met yet and gives up after 10 seconds without an answer. A `core.sshCommand` set in the repository or in the owner's git config replaces these settings. It is where a deploy key that serves one repository goes;
- in VPN mode, the hub machine's own agent reaches the hub over an internal network and the internet over a second one (`agent-egress`), so it fetches and clones like any other; an install still on a `docker-compose.vpn.yml` from before 0.3.0 has to update it ([Troubleshooting](#troubleshooting)).

Removing a project only stops hinoko from following it: its files stay on the server.

The **hinoko** project is there from the start: the agent of the hinoko machine finds the folder hinoko runs from (the Compose project of its own container, through the Docker socket of the mounted root; set `HINOKO_INSTALL_DIR` on the agent to name it yourself) and the hub follows it, on stable releases (`v*`). It can be renamed or switched to a branch, not removed. If hinoko moves to another folder, the new one takes its place and the old one becomes an ordinary project. Only the agent of this hub's own install counts: it writes a random key to the `local` volume it shares with the hub (`HINOKO_LOCAL_KEY_FILE`) and sends it when it connects, so an agent on another machine where hinoko is installed too never takes the hinoko project's place; its hinoko folder can be added as an ordinary project.

### Versions

Each git project follows either a **branch** or **releases**, chosen in the **Version** section of its page:

- **Branch**: the checked-out branch, compared with the same branch on `origin`. The branch shows `+N` when it is N commits behind; **Get the commits** moves it forward (fast-forward only). Another branch of the remote can be picked from the list.
- **Releases**: the newest git tag matching a pattern (`v*`, `v1.*`; `*` stands for any characters, `?` for one), in version order (`v1.10` after `v1.9`), stable versions only unless unticked (`v2.0.0-rc.1` is a pre-release). A newer matching tag shows as `↑ v0.3.0`; **Install** checks out a tag (also an older one, to roll back). GitHub and GitLab releases are git tags, so any git host works.

The agent fetches each git project from its remote every 10 minutes (**Check** does it at once), so it needs the same access as for a clone. When the remote refuses access, the wait doubles after each refusal in a row, up to 6 hours. Any other outcome brings it back to 10 minutes. With git 2.29 or later on the server, a fetch leaves the owner's `FETCH_HEAD` as it is. When the remote can't be read, the branch and tag lists show the ones already in the repository, with a notice. Switching is refused while the folder has uncommitted changes, so nothing local is lost. Switching changes the files only, unless the project has deployment commands (below): the confirmation then offers to deploy right after.

### Deployment

Each project has an ordered list of **commands**, edited in the **Deployment** section of its page (prefilled from the detected stack, e.g. `docker compose up -d --build`, until saved). A script of the project folder is run like any command (`./deploy.sh`). **Deploy** runs them, and so does switching version with "then deploy" ticked:

- they run one after the other, in the project folder, **as root on the server**: the agent `chroot`s into the server's root it has mounted, so `docker compose` and the rest are the server's own, with its paths. They run in a login shell, with root's usual environment (its profile, e.g. `~/.cargo/bin` added by rustup). Every administrator can edit and run them.
- the first command that fails (non-zero exit code, or 30 minutes without finishing) stops the deployment;
- the output appears live and is kept, with who started it, for the last 20 deployments of the project. Only its first 512 KB are kept: past that the log says it was cut, the commands go on and their output is dropped. One deployment runs at a time per project.

The built-in **hinoko** project deploys with `docker compose pull`, then `docker compose up -d` run from a temporary container, `hinoko-self-update`, which outlives the hub and agent it recreates. The pull and its errors (a missing tag, a package that is not public) show in the deployment's log, and a failed pull stops the deployment before anything restarts; the deployment is marked successful once the temporary container has started, and `docker logs -f hinoko-self-update` on the server follows the restart. The pull also refreshes `postgres:18-alpine` to the latest 18.x, which recreates the database container when a minor version came out. With an install [built from source](#build-from-source), the same commands rebuild the images.

### Backups

The **Backups** section of a project's page, and the **Backups** page for every project, take a backup now, set automatic backups, and restore, download or delete a backup:

- A backup is a `.tar.gz` archive written by the server's agent to `/var/backups/hinoko/<project id>/` **on that server** (`HINOKO_BACKUP_DIR` on the agent for another folder, outside every project). It is written to a temporary file, then renamed once complete, and is readable by root only: it holds the project's files, `.env` included, so treat it as a secret. Inside: a `hinoko-backup.json` manifest, the folder under `folder/` and each volume under `volumes/<name>/`.
- When the folder has a Compose file and Docker is reachable on the server (the server's own `docker`, run as root in the mounted root like deployment commands), the named volumes of its Compose project, external ones excepted, are archived too. They are copied while the containers run: for a database, have a deployment command or a cron job write a dump into the folder, or stop the stack first. Otherwise the backup holds the folder only and says why (Docker not reachable, Compose file unreadable, or the built-in **hinoko** project, whose volumes hold the hub's own database).
- **Restore** asks for the project's name. The agent extracts the archive next to the folder first (refusing absolute paths, `..`, hard links and devices, and never writing through a link), then stops the project's running containers, puts the folder and the volumes' content in place, and starts the containers again, even when that step failed. The folder it replaced is deleted afterwards.
- **Automatic backups** run every day or every week, at a time chosen in your time zone (stored in UTC). A backup due while the server is offline, or the folder missing, runs once when it can, then on schedule again. After each one, the oldest scheduled backups beyond the number kept are deleted; manual ones stay until deleted. The last 10 failed attempts stay in the history.
- One backup or restore runs at a time per project, and deploying waits for a restore to end. A backup or restore cut short by the server going offline or the hub restarting is marked failed.

To download a backup, use the download button beside it and type your password again. The hub streams the archive from the server's agent through a link that works once, for a minute, and records the download in the activity journal. For a regular copy off the server, use the usual tools, for example from another machine in a cron job:

```sh
rsync -a root@server:/var/backups/hinoko/ ./hinoko-backups/
```

Deleting a backup in hinoko deletes its archive; removing a project leaves its archives on the server, to delete by hand.

### Containers and logs

The agent reaches the server's Docker through the socket of the mounted root (`/var/run/docker.sock`; `HINOKO_DOCKER_SOCKET` names another one), so `-v /:/host` is all it needs. A server's page lists its containers, stopped ones included, with their state, image, ports and restarts; each can be started, stopped or restarted. A project's page lists the containers Docker Compose started from its folder (their `com.docker.compose.project.working_dir` label is the project's path) and restarts them all at once; the command palette's **Restart a container** does the same. A container that starts, stops, crashes or changes health shows on these pages within a second or two, because the agent follows Docker's events. When it can't follow them, or runs an older version, the pages ask for the list every 10 seconds instead.

While a list shows running containers, it shows the CPU and memory each one uses, measured every 5 seconds. CPU counts in percent of one core, like `docker stats`. 200 % means two busy cores. Memory leaves out the page cache the container could give back. Its limit shows on hover. The agent measures only while a page shows running containers.

A stopped container can be deleted from its menu. Docker deletes it with its logs and the files it wrote outside its volumes. Its volumes stay. A running container has to be stopped first. The menu of hinoko's own containers has no **Delete**.

**Delete unused images** on a server's page deletes every image that no container uses, running or stopped, like `docker image prune -a`. It shows the disk space freed. A deleted image is pulled or built again when a container needs it.

The **Logs** page follows a container's output live (`/logs?server=…&container=…` links to one): its last lines, then the new ones, with the error output highlighted, a filter and a pause. When the container stops, the log ends, and it follows again once the container is back. Up to 16 logs are followed at once per server.

Starts, stops, restarts, deletions and image cleanups done from hinoko appear in the activity journal, and so do the restarts Docker does by itself (restart policy), as Docker reports them: one entry per container and per hour at most, counting the restarts in between, so a container crashing in a loop does not flood the journal.

## Network and domains

A project's domains are listed on its page, and every project's on **Network & domains**. The hub checks each one every 10 minutes, and at once with **Check now**: its DNS records (A and AAAA), `GET /` over HTTPS, and the certificate, verified like a browser would. A name that does not resolve, cannot be reached, answers a server error (`5xx`) or presents an invalid certificate is down. A certificate expiring within 14 days, a name pointing elsewhere than the project's server, or a domain's port that nothing listens on or that another project's container publishes needs attention. Going down, coming back and a certificate starting to expire appear in the activity journal.

### Traffic and uptime

The chart button of a domain's row shows its traffic and availability over the last hour, 6 hours, day or week.

- **Traffic**: requests by status class, response time at the median and 95th percentile, and bytes received and sent, minute by minute. Only the domains the server's [reverse proxy](#reverse-proxy) serves are counted. Caddy counts the requests of each name, and the agent reads those counters on Caddy's admin socket every minute: nothing is reloaded and no log is read. A name under a wildcard domain counts for the wildcard. Requests on port 80, which only redirect to HTTPS, are left out. Response times are estimates within the buckets of Caddy's histogram. The p95 response time of the period is the average of the minutes' 95th percentiles, weighted by their requests, not a percentile of the whole period.
- Caddy also keeps counters for names it doesn't route, and for routed names requested with a port. Past 1,000 such names, or once its counters outgrow 16 MiB, the agent has Caddy load its configuration again to start them over, at most once every 10 minutes. Like any configuration change, this closes open WebSocket connections. While the counters can't be read, the panel says since when requests aren't counted.
- **Uptime**: the share of the domain's checks that did not find it down, over the last 24 hours, 7 days and 30 days. Time without checks, while the hub is stopped, does not count. The checks chart gives each check's response time, in red when one found the domain down.
- **Top paths and clients**: with the [access log](#access-log) on, the paths, without their query, and the client addresses seen most often in the last lines of the log. The agent reads them when the panel opens, and the hub keeps none of them.
- Traffic and checks are kept as long as the server metrics, and deleted with them.
- An agent older than the hub counts nothing: the panel says to update it.

### Behind a CDN

A domain proxied by Cloudflare resolves to Cloudflare's addresses, and its HTTPS check only meets Cloudflare's edge. hinoko recognises Cloudflare (other CDNs are not recognised yet):

- A name whose addresses are all Cloudflare's, or Cloudflare's and the server's, shows as **behind Cloudflare** in place of where it points, and gets no "points elsewhere" warning. A name with one address that is neither still gets it: a record left pointing elsewhere.
- Cloudflare's published ranges ([IPv4](https://www.cloudflare.com/ips-v4), [IPv6](https://www.cloudflare.com/ips-v6)) are built into the hub, which downloads them again at start, then every day, and an hour after a failure. A failed download, or a list that does not read in full, keeps the ranges in use.
- The check through Cloudflare stays as it is (its row says **HTTPS (Cloudflare)** and **Certificate (Cloudflare)**). Alongside it, the hub checks the **origin**: it connects to the server's own public addresses on port `443`, never to an address a DNS answer gave, with the domain as the TLS name and `Host`, verifies the certificate against the public roots and asks for `/`. The origin failing the TLS handshake or the request, answering a server error or presenting an invalid certificate marks the domain down, and so does an origin refusing the connection or letting it time out while the check through Cloudflare fails too. The origin's certificate expiring within 14 days needs attention and is journaled like the public one. This is what catches a certificate of the server's [reverse proxy](#reverse-proxy) that failed to renew, which visitors would see as Cloudflare errors (`526`).
- The origin is checked at the public addresses the server's agent reports (those of its network interfaces). A server behind NAT has none: its row says the origin is not checked.
- If the server's firewall only lets Cloudflare's addresses reach port `443`, let the hub's address in too. Until then the hub cannot connect to the origin, and while Cloudflare serves the name the domain needs attention rather than being marked down. The origin needs a publicly trusted certificate, like the Let's Encrypt ones of hinoko's proxy (what Cloudflare's **Full (strict)** mode expects too): a Cloudflare Origin CA certificate fails the check.

## Reverse proxy

hinoko can run a reverse proxy on each server, driven by the domains of its projects. On a server's page, **Reverse proxy** → **Enable** starts `hinoko-proxy`, a [Caddy](https://caddyserver.com) container, and from then on:

- Every domain of the server's projects that has a port is served at `https://<domain>` and forwarded to `127.0.0.1:<port>` on the server; one that leads to a container instead is forwarded to that container ([Domains that lead to a container](#domains-that-lead-to-a-container)), and one that redirects gets the redirect from the proxy ([Domains that redirect](#domains-that-redirect)). A domain is left out when it has none of them, when its port is 80 or 443, when a domain of another project leads to the same port, or when a container of another project publishes that port; its row (project page, **Network & domains**) and the panel say why. An exact name wins over the wildcard above it.
- `http://` redirects to `https://`. A name no domain declares gets no answer at all (the connection is closed), and responses carry no `Server` header.
- Certificates come from Let's Encrypt, without an account email: Let's Encrypt no longer sends expiry emails, and hinoko's domain checks already warn 14 days before a certificate expires. Point each domain's DNS at the server and open `80/tcp` and `443/tcp` ([Firewall](#firewall)) first: the certificate challenge comes in on port 80.
- A wildcard (`*.example.com`) gets no wildcard certificate, which would need access to the DNS: each name one label under it gets its own certificate the first time it is asked for (on-demand TLS), once Caddy has checked with a loopback-only endpoint that the name is declared. The first visit of a new name waits a few seconds for it, and Let's Encrypt's rate limits apply.
- The routes follow the domains: adding, removing or re-porting a domain, a port conflict appearing or going, or removing a project sends the whole configuration again, and so does the agent reconnecting. Caddy switches without dropping connections; if it refuses a configuration, it keeps the routes it had and the panel shows why.

How it runs:

- The container uses the server's network (`--network host`) and restarts unless stopped. Its root file system is read-only, it runs with `no-new-privileges` and no capability but binding ports below 1024, and it sees nothing of the server but `/var/lib/hinoko/proxy` (certificates in `data/`, its last configuration in `config/`), readable by root only.
- Caddy's admin API listens only on a unix socket in that folder (`admin/caddy.sock`, mode `0600`), never on a TCP port; the agent loads the configuration through it. With wildcards, Caddy also asks `127.0.0.1:20190` (its own loopback-only endpoint) before getting a certificate.
- The agent refuses to start it while something else listens on port 80 or 443, and names it (process or container): stop that web server, or put its sites behind hinoko's proxy as domains with a port. It needs Docker and the server's root (`-v /:/host -e HINOKO_HOST_ROOT=/host`, see [Add a server](#add-a-server)): without them, the panel says the proxy is unavailable and why.
- The image is `caddy:2.11.9`, pinned by the digest of its multi-arch index (`caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7`, so amd64 and arm64 servers both resolve it): a moved tag on Docker Hub changes nothing. It is pulled the first time; `HINOKO_PROXY_IMAGE` on the agent names another one (a mirror, a newer version, a plain `name:tag` or a reference with a digest), used when the container is next recreated. A container started by an older agent from `caddy:2.11.9` is recreated once, the first time the newer agent applies a configuration (a few seconds without service).
- When the server reboots, Docker starts the container again with its last routes, before the agent is back.
- Docker keeps the container's output in files of 20 MB, five at most, so the [access log](#access-log) cannot fill the disk. A `hinoko-proxy` created by an agent before 0.3.0 kept every line: the first time the newer agent applies a configuration, it recreates the container (a few seconds without service, like an image change), unless its log is already bounded.
- **Disable** stops and removes the container; `/var/lib/hinoko/proxy` stays, so its certificates are reused next time. Enabling, disabling and failures (once per distinct error) appear in the activity journal; **Try again** applies the configuration again after a failure.

### Domains that lead to a container

Since v0.3.0, a domain can lead to a container of its project instead of a port of the server: in the domain's target (or when adding a list), choose **Container**, then the Compose service and the port inside its container (the services and the ports they expose are suggested). Nothing needs to be published (`ports:` in the Compose file): the proxy shares the server's network and reaches the container at its address on one of its Docker networks.

- The container is the one Docker Compose started for that service from the project's folder (its `com.docker.compose.project.working_dir` label is the project's path); for the built-in **hinoko** project, the one of that service in hinoko's own Compose project. Containers of `docker compose run` are not taken. With several (`--scale`), every running container the proxy reaches is an upstream and requests go round robin. A request that cannot connect to one tries another. The application's own `5xx` answers pass through untouched. A stopped container leaves the rotation within a second, when the agent sees its Docker event. A running container on no reachable network is skipped, the others still serve. With a single container, nothing changes.
- The proxy reaches it on a `bridge` network that is not `internal`, such as the project's `default` network, at its IPv4 address (else IPv6). A container only on internal networks, `network_mode: host`, `none` or an overlay is not reached.
- While the container is missing, stopped or not reached, the domain answers `502`, and its row says why (with the networks it is on). The domain's checks see that `502` like any other answer.
- The agent looks the container up again when Docker says a container started, stopped or changed networks (half a second later, once a `docker compose up` settles), and every 5 minutes: a recreated container is followed within a second or so, and Caddy reloads only when an address changed. It only follows while it is connected to the hub; it looks again when it reconnects.
- Agents before 0.3.0 cannot do it: their server leaves those domains out (the panel and the domain's row say the agent needs updating) and keeps routing the others.
- A container target is the project's own: two projects may lead to the same service name and port without sharing anything, and the domain checks do not look for a listening port on the server.

### Domains that redirect

A domain can send its visitors to another address instead of an app: `www.example.com` to `example.com`, or an old domain to a new one. In the domain's target (or when adding a list), choose **Redirect**, then type the destination.

- The destination is a domain name (`example.com` stands for `https://example.com/`) or an `https://` URL, with a path or a port if needed. `http://`, other schemes, IP addresses, a user or password and names that only exist inside a network are refused. So is the domain's own name, or a name under a wildcard domain, which would redirect forever.
- **308 permanent**, the default, tells browsers and search engines that the move is for good, and they remember it. **307 temporary** is not remembered. Both keep the method and body of the request.
- **Keep the path and query**, on by default, adds what was asked for after the destination's path: with `https://example.com/blog/`, `https://www.example.com/a?b=1` goes to `https://example.com/blog/a?b=1`. Off, every request goes to the destination itself. A destination with a query or a fragment cannot keep the path.
- The proxy answers the redirect itself, without any app or port. The name still gets its own certificate, so `https://` on the old name works, and `http://` first redirects to `https://` on the same name.
- On a project with [sign-in protection](#protected-domains), visitors sign in before they are redirected; with `HINOKO_VPN_ONLY=true`, the name stays closed outside the tunnel like the others. [Access limits](#access-limits) apply. [Response headers](#response-headers) do not.
- The destination is used as written: braces are not read as Caddy placeholders.
- The domain's checks count the `308` or `307` as an answer, so the domain is up.
- Setting, changing or removing the redirect appears in the activity journal with the destination.
- An agent older than the hub cannot answer it: the panel and the domain's row say so, and its proxy closes the name to everyone until the agent is updated.

### Headers apps receive

The proxy sets these on every request it forwards to an app, replacing any value the visitor sent:

- `X-Forwarded-For`: the address of the connection alone, not a list.
- `X-Real-IP`: the same address, for apps that read this header.
- `X-Forwarded-Proto`: `https`. `X-Forwarded-Host`: the name the visitor asked for.
- `X-Hinoko-User`: the signed-in user, or `token:<name>` for an [access token](#access-tokens), on [protected domains](#protected-domains) only.

The address is the visitor's: when hinoko is behind a CDN or another proxy, it is theirs instead, as the proxy trusts no `X-Forwarded-For` from anyone. Through the hub's tunnel ([VPN mode](#vpn-mode)), it is the visitor's address in the tunnel. Trust these headers only from the proxy: for an app on the server itself, that is `127.0.0.1`; for an app in a container, the gateway of its Docker network. Agents before 0.3.0 pass on the `X-Real-IP` a visitor sends.

### Access log

Off by default. **Reverse proxy** → **Access log** → **Turn on** makes Caddy write each request for a routed name, on ports 80 and 443, to the standard output of `hinoko-proxy` as one JSON line. It applies live, without restarting the proxy, and turning it on or off appears in the activity journal.

- Each line holds the time (`ts`, Unix seconds), the request (`request.host`, `method`, `uri`, `remote_ip` and `client_ip`, headers) and the answer (`status`, `duration`, `size`). Caddy's own messages stay on its error output, so the access lines are the standard output alone.
- Read it on the **Logs** page (the panel links to `hinoko-proxy`) or on the server with `docker logs -f hinoko-proxy 2>/dev/null`. The format is Caddy's default JSON, which log tools such as GoAccess read.
- Never written: the sign-in code of [protected domains](#protected-domains) (requests to `/.hinoko/callback` are skipped), and the values of the `Cookie`, `Authorization`, `Proxy-Authorization` and `Set-Cookie` headers, which Caddy replaces with `REDACTED`. A secret an app puts in its own URLs or other headers is written as it is.
- Only names the proxy routes are logged: requests for any other name (scanners hitting the server's address) are not. Visitors the hub relays from its tunnel appear with their own address.
- An agent before 0.3.0 cannot write it: the panel says so, and nothing is sent to it.

### Protected domains

A project's domains can ask for a hinoko sign-in before anything reaches the app: on the project's page, **Sign-in protection** → **Protect**. Administrators get in, and the members given the project (see [Accounts](#accounts)). It needs the hub's public address in `HINOKO_PUBLIC_URL` ([Configuration](configuration.md)), where visitors sign in (not in VPN-only mode, see below), and works on the domains the server's reverse proxy serves.

- A visitor without a session for that domain is sent to the hub, which sends them on to its sign-in page when they are not signed in there either, then back to the page they asked for. Only pages (`GET`, `HEAD`) are sent there; anything else gets `401`.
- Coming back, the browser goes through `https://<domain>/.hinoko/callback` with a single-use code valid one minute; the proxy answers that path itself (the app never sees it) and sets a cookie for that domain alone (`__Host-hinoko-gate`: `Secure`, `HttpOnly`, `SameSite=Lax`, no `Domain`). The hub's own session cookie is left as it is, and only declared domains of protected projects are ever redirected to.
- The app gets the request with the user's name in `X-Hinoko-User` (percent-encoded UTF-8 when it holds anything but printable ASCII); the proxy drops any `X-Hinoko-User` a visitor sends, and its underscore spellings (`X_Hinoko_User`, which many app servers read as the same header), on every domain, and the gate's cookie before the app.
- **Open paths** are reached without signing in, with everything below them (`/health` opens `/health` and `/health/…`, not `/healthz`): health checks, webhooks.
- **Access tokens** let scripts and other servers through without signing in, on every path and with any method: see [Access tokens](#access-tokens).
- A domain session ends with the hub session that opened it: signing out, revoking that session from the **Sign-in** page, or its expiry ends it within seconds. Removing the protection ends them all.
- Each sign-in to a domain is recorded in the sign-in journal with its domain; turning the protection on or off and changing its open paths appear in the activity journal.
- The proxy asks the server's agent about each request, on a unix socket in its folder (`gate/gate.sock`, mode `0600`), and the agent asks the hub over its connection, keeping each answer five seconds: while the agent cannot reach the hub, protected domains answer `503`. An agent older than the hub does not serve protected domains at all; the panel says so until it is updated.
- With `HINOKO_VPN_ONLY=true`, protected domains are hidden like the hub: outside the tunnel, no certificate and no answer. Inside it, the hub relays those under the tunnel zones you declare, with certificates of its own authority that each device trusts, and visitors sign in on its tunnel address: see [Protected domains in the tunnel](vpn.md#protected-domains-in-the-tunnel). Unprotected domains are not affected.

#### Access tokens

An API on a protected domain, called by scripts or other servers, takes an access token of its project instead of a sign-in. On the project's page, **Sign-in protection** → **Access tokens** → **Create token**: give it a name and an expiry (none by default), then copy the token. It is shown once.

```sh
curl -H "X-Hinoko-Token: hk_…" https://api.example.com/v1/status
```

- A valid token lets the request through on every domain of its project, whatever its method and path. The app gets `token:<name>` in `X-Hinoko-User`. Its own `Authorization` header is left as it is.
- A missing, unknown, expired or revoked token gets the same answer as a visitor without a session: `GET` and `HEAD` go to the sign-in, anything else gets `401`. A token of another project is refused.
- The proxy removes `X-Hinoko-Token`, and its underscore spellings, before any app gets the request, on every domain. The access log writes it as `REDACTED`.
- **Revoke** deletes it. The agent keeps each answer five seconds, so a revoked token stops working within seconds. Turning the protection off keeps the tokens: they work again when it is back on.
- The hub keeps only each token's SHA-256, the account that created it and when it was last used. Creating and revoking a token appear in the activity journal; using one does not.
- A project has 100 tokens at most. An agent older than the hub refuses every token, and the panel says so until it is updated.

### Response headers

A domain can set headers on its app's responses (`X-Frame-Options`, `Content-Security-Policy`, `Strict-Transport-Security`...): on the project's page, the **Headers** chip of the domain opens the list. A header set there replaces the app's own value of the same name. They are set on what the app answers, on open paths and after sign-in on protected domains; not on the redirect to HTTPS, the sign-in redirects and `401` of the gate, nor on error answers of the proxy itself.

- Up to 20 headers per domain. A name is letters, digits and `` !#$%&'*+-.^_`|~ ``, 64 characters at most, once per domain whatever its case. A value is 1 to 4096 printable ASCII characters (no accents, tabs or line breaks); leading and trailing spaces are dropped.
- Names the proxy, the gate or the connection manage are refused: `Server`, `Via`, `Alt-Svc`, `Set-Cookie`, `X-Hinoko-User`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and `Content-Length`.
- Values are used as written: braces are not read as Caddy placeholders, so a JSON value (`Report-To`, `NEL`) works.
- Changes apply at once, without restarting anything, and appear in the activity journal with the header names (never their values).
- An agent before 0.3.0 does not set them: the domain is served without its headers, and the domain says so until the agent is updated.

### Access limits

A domain can admit only some addresses, and cap the size of a request: on the project's page, the domain's limits chip (**No limits** until some are set) opens them.

- **Allowed addresses** are IPv4 or IPv6 addresses and CIDR ranges (`203.0.113.7`, `198.51.100.0/24`, `2001:db8::/32`), 50 at most, one per line. A range is stored as its network (`10.1.2.3/8` becomes `10.0.0.0/8`), and duplicates are dropped. Any other client gets no answer: the connection is closed, on port 443 as on port 80, which no longer redirects it. An empty list admits anyone.
- The limits of a wildcard cover the names under it that have no domain of their own. An exact name follows its own limits. Through the hub's tunnel ([VPN mode](#vpn-mode)), the address checked is the device's in the tunnel.
- Behind Cloudflare, the address checked is the visitor's: from Cloudflare's [ranges](#behind-a-cdn) only, the proxy reads it in `CF-Connecting-IP`. The proxies get new ranges as soon as the hub downloads them. Anyone else is checked at the address of its connection. Apps still get the address of the connection ([Headers apps receive](#headers-apps-receive)). Behind another CDN, the address checked is the CDN's edge: allow its ranges, and filter visitors at the CDN.
- The hub's [checks](#network-and-domains) come from the hub's own address. Unless it is allowed, they only see the certificate: the domain's row says the hub is not allowed, and its status follows the DNS and the certificate. Behind Cloudflare, the edge's `520` counts as that refusal, unless the hub reaches the server directly and gets an answer or a TLS error from it.
- **Maximum request size** is in MB (1 to 10240, of 1,048,576 bytes). A larger request body gets `413` before it reaches the sign-in gate or the app. Empty means no limit.
- Changes apply at once and appear in the activity journal with the addresses and the size.
- An agent older than the hub cannot apply them, and the domain says so until the agent is updated. Its proxy closes the domain to everyone, even under a wildcard. An agent older than 0.2.0 cannot close the domain either. Its proxy leaves the name out, so a wildcard above it serves the name without limits.

### The hub behind its own proxy

On the hub's machine, the built-in proxy can serve hinoko itself, in place of the Caddy installed by hand in [HTTPS with a reverse proxy](#https-with-a-reverse-proxy). That Caddy holds ports 80 and 443, so the switch is done through an SSH tunnel:

1. On the **hinoko** project's page, add the domain `hinoko.example.com` with port `8080`.
2. In `.env`, keep `HINOKO_PORT=127.0.0.1:8080` and set `HINOKO_PUBLIC_URL=https://hinoko.example.com` and `HINOKO_TRUST_PROXY=true`, then `docker compose up -d`. The proxy is then the only way in, and it sends the visitor's address in `X-Forwarded-For`. The session cookie becomes `Secure`.
3. Open a tunnel from your machine, `ssh -L 8080:127.0.0.1:8080 root@hinoko.example.com`, and sign in at `http://localhost:8080`.
4. On the machine, stop the old Caddy: `systemctl disable --now caddy`.
5. In the tunnelled UI, on the hub machine's server page, enable the reverse proxy. `https://hinoko.example.com` answers again within seconds; close the tunnel.

In VPN-only mode, keep the hub out of its own proxy: the proxy's connections do not come through the tunnel, so the hub would close them. The domains of projects are not concerned: see [Protected domains in the tunnel](vpn.md#protected-domains-in-the-tunnel).

## Alerts

Open alerts show at the top of the overview and in the bell, the most severe first. The hub checks the rules below every 30 seconds. An alert opens when its condition starts and resolves when it ends. A condition has at most one open alert per subject. Each opening and resolution goes to the activity journal.

| Alert | Severity | Opens when | Resolves when |
| --- | --- | --- | --- |
| Server offline | critical | the server has been offline for longer than the threshold | the server is back |
| Disk almost full | warning | the server's last known disk use is above the threshold | the disk use is at least 2 points below the threshold |
| Domain down | critical | the domain's checks find it down | the domain answers again |
| Certificate expiring | warning | the domain's certificate, or the origin certificate behind a CDN, expires within 14 days | the certificate is renewed |
| Server errors | warning | more than the threshold's share of the domain's requests got a server error (`5xx`) over the last 5 minutes, out of 20 requests or more | the share is at the threshold or below, or the domain served nothing for 5 minutes |
| Deployment failed | warning | the project's last deployment failed | a deployment succeeds |
| Backup overdue | warning | automatic backups are on and none succeeded for twice their interval, 2 days for daily ones | a backup succeeds, or automatic backups are turned off |
| Security check failed | warning | a check of the server's [security checklist](#security-checklist) fails | the check passes |
| Exploited vulnerability | critical | the last [scan](#vulnerabilities) of a location (system, image or project) found a vulnerability of CISA's catalog of exploited ones | a scan that succeeds finds none there |
| Critical vulnerability | warning | the last scan of a location found a critical vulnerability with a fixed version, and no exploited one | a scan that succeeds finds none there |
| Disk filling up | warning | the server's [disk forecast](#server-resources) says it is full within 7 days | the forecast says 8 days or more, or the disk stops filling up |
| Out-of-memory kill | warning | the kernel killed a process of the server for lack of memory in the last hour | an hour passes without a kill |
| CPU taken by the host | warning | the server's CPU steal averaged more than 10 % over the last 15 minutes | the steal averages 5 % or less |

Set the thresholds under **Settings › Alerts**. By default, a server alerts after 5 minutes offline and above 90 % disk use, and a domain above 5 % of server errors. The last three alerts have fixed thresholds.

After a hub restart, offline alerts wait for the threshold again before opening. Alerts open before the restart stay open. Removing a server, project or domain resolves its alerts at the next check. Resolved alerts are kept as long as the activity journal.

### Notification channels

Add a channel under **Settings › Notification channels**. It gets a message when an alert opens and when it resolves. Each channel picks the alerts it gets: all, warning and critical, or critical only. **Test** sends a test message at once and shows the answer when it fails.

What each type needs:

- **Webhook**: an `http://` or `https://` URL. It receives a `POST` with this JSON body:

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
    "url": "https://hinoko.example.com"
  }
  ```

  `event` is `alert_opened`, `alert_resolved` or `test`. A test has `alert` set to `null`. `url` is the hub's `HINOKO_PUBLIC_URL`, when set.
- **ntfy**: the topic's URL, e.g. `https://ntfy.sh/my-servers`, or a topic on your own server. A protected topic also needs an access token. A critical alert opens with the highest priority, a warning with a high one.
- **Discord**: a channel's webhook URL, from **Edit channel › Integrations › Webhooks**. Messages never mention anyone.
- **Telegram**: the token of a bot created with `@BotFather`, and the ID of the chat it writes to. The ID is a number, negative for a group, or `@name` for a public channel. Add the bot to the group or channel first.

Messages are in English. A failed delivery is tried again after 30 seconds, then after 2, 10 and 30 minutes, 5 attempts in all. A `4xx` answer other than `408` and `429` refuses the message and ends the attempts.

A channel gets an alert's resolution only after its opening. When an alert resolves before its opening is delivered, the channel gets neither.

A channel's URL and token can't be read back once saved. To change them, remove the channel and add it again. The hub stores them encrypted with its [secret key](#back-up-and-restore).

## Security checklist

A server's page lists how exposed the server is, under **Security checklist**. Its card counts the points to fix, on the overview too. The agent checks when it connects, then every hour. **Check now** checks again. hinoko only reports: it changes nothing on the server.

Each check is passed, to watch, to fix or not checked. A check hinoko cannot make on a server shows "Not checked", never "Passed". Updates are checked on Debian and Ubuntu only for now. An agent without `-v /:/host` checks nothing.

A check to fix opens a **Security check failed** [alert](#alerts), resolved once the check passes. Checks to watch open none.

### Firewall check

The agent reads the firewall the server starts at boot: `ufw`, else `nftables` (`/etc/nftables.conf`, enabled at boot), else `iptables-persistent` (`/etc/iptables/rules.v4` and `rules.v6`). The check passes when incoming connections that no rule allows are dropped over both IPv4 and IPv6. It fails when no firewall is on, or when the firewall accepts them.

The firewall must drop them over IPv4 and IPv6. SSH and most programs also listen on IPv6. A server with IPv6 turned off only needs IPv4. Each tool filters IPv6 when:

- `ufw` has `IPV6=yes` in `/etc/default/ufw`, its default. Run `ufw reload` after changing it.
- `nftables` drops input in an `inet` table, or in both an `ip` and an `ip6` table. A table without a family is an `ip` table.
- `iptables-persistent` has `:INPUT DROP` in `rules.v6` too, or a last `-A INPUT -j DROP` rule.

With `ufw`, open SSH before turning it on:

```sh
ufw default deny incoming
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw enable
```

Open only the ports listed under [Firewall](#firewall). Docker publishes ports past these rules: see [Open ports](#open-ports).

### SSH sign-in

The agent reads the settings of the SSH server with `sshd -T`, else from `/etc/ssh/sshd_config` and its includes.

- **Password sign-in** fails when SSH accepts a password, also through keyboard-interactive sign-in. Bots try passwords on every public SSH port all day long.
- **root sign-in** fails when root can sign in with a password. It is to watch when root can sign in with a key: a personal account with `sudo` leaves a trace of who did what.

First add your public key to `~/.ssh/authorized_keys` and check that it signs you in. Then create `/etc/ssh/sshd_config.d/00-hardening.conf`:

```
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
```

Reload SSH with `systemctl reload ssh` (`sshd` on some systems). `sshd` keeps the first value it reads, so the file's name sorts before the others of the folder (some cloud images add one that turns passwords on).

The check reads the global settings only. A `Match` block that lets some users or addresses sign in with a password is not checked. Review those blocks yourself.

### Open ports

The check lists the TCP ports listening on a public address, and the ports Docker publishes on one, with their program or container. SSH, HTTP, HTTPS, the hub's port and its VPN tunnel's port are expected. Another service of hinoko's Compose project, such as its database, is listed like any container. Any other port is to watch. Loopback and private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`) are not public.

Docker publishes ports through its own iptables rules, which `ufw` does not filter. Publish a container's port on loopback only (`"127.0.0.1:5432:5432"` in its compose file), or remove its `ports:` when only other containers use it. A program listening on `0.0.0.0` usually has a setting to listen on `127.0.0.1` instead.

### System updates

- **Security updates** are to watch when `apt-get` would install updates from a security archive. Install them with `apt update && apt upgrade`. The count is as fresh as the package lists, which `apt update` refreshes. Package lists older than 7 days are to watch too, even with no update waiting. Automatic updates refresh them every day.
- **Reboot** is to watch when updates wait for a reboot (`/run/reboot-required`), such as a new kernel.
- **Automatic updates** are to watch when `unattended-upgrades` is missing or off. Turn them on with `apt install unattended-upgrades`, then `dpkg-reconfigure -plow unattended-upgrades`.

### Hub port

On the hub's server, the check fails when Docker publishes the hub's port on a public address, past the reverse proxy and the firewall. Set `HINOKO_PORT=127.0.0.1:8080` in `.env`, then run `docker compose up -d`. The check shows "Not checked" while Docker cannot be read or the hub restarts.

The same server also shows whether every account signs in with a second factor: see [Two-factor authentication](#two-factor-authentication). It is to watch while an account has not set it up, even when the workspace requires it. Until then, whoever has the account's password can set it up.

## Banned addresses

**Security** lists the addresses banned from every server. **Ban an address** bans one for 1 hour, 24 hours, 7 days or 30 days. **Lift** ends a ban before its end. Bans, lifts and changes to the addresses never banned appear in the activity journal. Only administrators see and change them.

Each agent gets the whole list when it connects and on every change:

- Its server's firewall drops every packet from a banned address, on every port: SSH, the reverse proxy and the ports Docker publishes. The agent keeps its own nftables table, `inet hinoko`. Its chains run on `input` and `forward` before the other rules, those of `ufw` and Docker included. The rest of the firewall stays as it is.
- Each address leaves the table at the end of its ban, even while the agent is stopped or the hub is unreachable.
- Its [reverse proxy](#reverse-proxy) closes their connections without an answer. Behind Cloudflare, it reads the visitor's address in `CF-Connecting-IP`, from Cloudflare's ranges only, as for [Access limits](#access-limits). There the firewall only sees Cloudflare's edge, which is never banned.
- While the agent can't reach the hub, it takes ended bans out of the proxy itself, within 2 minutes of their end.
- The agent never applies a ban to the address it reaches the hub at, so a ban can't cut it off from the hub.

The agent changes the firewall through a short-lived container, `hinoko-firewall`. It starts from the agent's own image, on the server's network, with `NET_ADMIN` as its only capability. `HINOKO_FIREWALL=false` leaves the firewall alone. The proxy then refuses banned addresses on its own, and the server's firewall shows as off. Set after bans were applied, it deletes the agent's table once. **Server firewalls** shows the state of each server. An agent older than the hub applies no ban until it is updated.

The hub never bans these addresses:

- addresses off the internet: private, loopback, link-local, shared (`100.64.0.0/10`), multicast and reserved ones;
- your own address, and the addresses of the sessions still signed in, each with its whole `/64` for IPv6;
- in [VPN mode](#vpn-mode), the tunnel's network, the networks of `HINOKO_VPN_ALLOW`, and the public address each peer's tunnel comes from, with its whole `/64` for IPv6;
- the servers' addresses, the address each agent connects from, and what the hub's `HINOKO_PUBLIC_URL` and `HINOKO_VPN_ENDPOINT` resolve to;
- Cloudflare's ranges;
- the addresses and CIDR ranges listed under **Never banned**, 100 at most. Adding one lifts the bans it covers.

The hub reads your address like the sign-in throttle does. It is the connection's address, or the last `X-Forwarded-For` entry with `HINOKO_TRUST_PROXY`. Through the tunnel, it is the public address your tunnel comes from. When the hub cannot tell it, it bans nothing. That happens when it only sees an address off the internet: on a local network, through an SSH tunnel, or behind a reverse proxy without `HINOKO_TRUST_PROXY`. Up to 5000 addresses can be banned at once, one address per ban.

## Vulnerabilities

The **Vulnerabilities** page lists the known vulnerabilities in what each server runs, found by its scanner, [Trivy](https://trivy.dev), in an optional container:

- the system packages of the server;
- the packages of each image its running containers use;
- each project's lockfiles: `composer.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`, `go.sum` and the others Trivy reads.

### Turn on the scanner

On the hub's machine, from the hinoko directory:

```sh
docker compose --profile scanner up -d
```

Keep the profile for the next `up` commands, or set `COMPOSE_PROFILES=scanner` in `.env`. `HINOKO_SCANNER_CPUS` (`1`) and `HINOKO_SCANNER_MEMORY` (`1g`) in `.env` set its limits.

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

The scanner reads the server's files without changing them (`/:/host:ro`). It reaches Docker through its socket to read the images in use. `:ro` on the socket does not make Docker's API read-only. The scanner's container can drive Docker fully, like the agent. Keep it on the pinned Trivy image.

The agent finds the scanner within a minute: the `scanner` service of hinoko's Compose project, or the container named `hinoko-scanner`. It scans once the scanner runs, then every night from 03:00 UTC, or as soon as the server is back when it missed a night. **Scan now** on the page scans at once. A location whose scan fails shows the error and keeps the results of the scan before. Its alerts stay open. The agent runs `trivy` in the scanner's container, one location after the other, so every scan stays within its CPU and memory limits. Nothing listens there. To turn it off, remove the container (`docker compose --profile scanner rm -sf scanner`, or `docker rm -f hinoko-scanner`). The last scan stays on the page.

### What is downloaded

Trivy downloads its vulnerability database from `mirror.gcr.io` when it is more than 6 hours old, at the next scan. It keeps it in its volume. Nothing about the server is sent: its telemetry and version checks are off.

Once a server has sent a scan, the hub downloads these every day, whole, so nothing tells them what the servers run:

- CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog: the vulnerabilities exploited in the wild;
- FIRST's [EPSS](https://www.first.org/epss/) scores: the probability that a vulnerability is exploited within 30 days;
- the release cycles of [endoflife.date](https://endoflife.date) for the distributions, runtimes and servers the scanner recognizes.

`HINOKO_KEV_URL`, `HINOKO_EPSS_URL` and `HINOKO_EOL_URL` point them at a mirror (see [Configuration](configuration.md)). A failed download keeps the previous one and is tried again an hour later.

### Reading the results

Filter by severity, by location (system, image, project), by server or project, and keep only the exploited ones or those with a fix. Each location lists its vulnerabilities, the exploited ones first, then the most severe. A scan too large to send at once leaves out its least severe findings.

- **Exploited**: in CISA's catalog. A location with one opens a critical [alert](#alerts).
- **EPSS**: the probability of an exploitation within 30 days.
- **Fixed in**: the first version without it. A critical vulnerability with a fix opens a warning alert for its location, unless an exploited one already did.
- **End of life**: the distribution, or a runtime or server (PHP, Node.js, Python, nginx, Apache, PostgreSQL, MySQL, MariaDB, Redis…), gets no fixes anymore. Runtimes are recognized in the system packages and in official images by their tag (`php:7.4-fpm`). A runtime from the distribution's packages may still get fixes from the distribution after its upstream end of life.

How to fix:

- **System packages**: upgrade them (`apt update && apt upgrade`, `dnf upgrade`, `apk upgrade`).
- **Image**: pull a newer tag, or rebuild the image on a newer base, then recreate its containers. For a project's image, deploy the project.
- **Project**: bump the dependency to the fixed version, update its lockfile, then deploy.

## Terminal

The **Terminal** button of a server (on its card and on its page) or the palette's **Open a terminal** opens a shell on that server in the browser, through the agent's own connection to the hub: no SSH port to open, no key to hand out.

- **Every administrator gets a root shell on every server**, as with deployment commands. Only make administrators of people you would give root to. Members never reach a terminal.
- The shell is root's login shell in the server's `/etc/passwd` (`/bin/sh` if it is missing), run like deployment commands: in a `chroot` into the server's root mounted by the agent, with root's usual environment and none of the agent's settings. It sees the server's files and processes (`--pid host`); its network and hostname are those of the agent's container. On a server whose agent has no `-v /:/host`, it is a shell in the agent's container.
- It ends, killing what it runs (as a closed SSH session does: a hangup, then a kill), when its panel is closed, when the server goes offline, and within seconds of the session it was opened from being signed out or revoked. Each opening is recorded in the activity journal.
- **Open a shell** in a running container's menu opens the same panel on a shell in that container, like `docker exec -it`. The shell is bash when the container has it, else `sh`. It runs as the container's default user, with the container's environment. Closing the panel hangs up, then kills, the processes the shell started in the container. So does a lost connection to the hub. It counts among the server's terminals, and the journal names the container. It needs an agent of the hub's version. An older agent is not asked, and the panel says to update it.
- A container shell still open when its agent stops or is updated keeps running in its container. Restarting the container ends it. This command ends it without a restart:

  ```sh
  docker exec <container> sh -c 'for p in /proc/[0-9]*; do if grep -qsF HINOKO_TERMINAL= "$p/environ"; then kill -KILL "${p#/proc/}"; fi; done'
  ```
- At most 8 terminals are open on a server at once.
- The hub only accepts a terminal from its own pages (the `Origin` must match the host): behind a reverse proxy, keep the `Host` header the visitor sent (Caddy does) or send it as `X-Forwarded-Host` with `HINOKO_TRUST_PROXY=true`.

## Accounts

The account made at setup is an administrator. Add the others in **Settings → Accounts**, each with a role:

- An **administrator** has every right: servers, projects, deployments, terminals, settings and accounts. It gets a root shell on every server. Only make administrators of people you would give root to.
- A **member** only signs in to the projects an administrator chose for it: their [protected domains](#protected-domains) and the [apps that sign in with hinoko](oidc.md) of those projects. On the hub, it sees its own profile and nothing else: its password, email address, preferences, two-factor setup and sessions. Every other route of the API answers `403`, and live updates and terminals are closed to it.

Rules:

- **Change access** on an account changes its role and its projects. Taking a right away, the administrator role or a project, signs the account out everywhere, with the domains and apps it was signed in to. Adding one keeps its sessions.
- An administrator does not change its own access: another administrator does.
- The hub always keeps an administrator. The last one can neither lose the role nor delete its account.
- A member reaching a protected domain of another project gets an empty `403` page. An app of another project, or of no project, gets `access_denied`.
- Moving an app to another project, or removing its project, signs the members who lose it out of that app.
- The workspace's [two-factor requirement](#two-factor-authentication) applies to members too.
- Accounts made before roles existed are administrators. Changes of access are in the activity journal.

## Two-factor authentication

An account can ask for a one-time code (TOTP, the 6 digits of any authenticator app: Aegis, 2FAS, Google Authenticator, a password manager…) after its password. Every administrator can open a root shell on every server, so turn it on.

- **Set it up** on the **Profile** page: enter your password, scan the QR code (or type the secret), enter a first code, and keep the 10 **recovery codes** shown once. Each works once if you lose the app; only their hashes are stored. Turning it off, or getting new recovery codes, asks for your password and a current code.
- **Signing in** takes two steps. After a right password the hub creates no session, only a pending sign-in that lasts 5 minutes and is deleted after 5 wrong codes. A code is accepted within one 30-second step either side of the current one, and only once: a code already used (even a few seconds ago) is refused, so wait for the next one. Every way of signing in to the hub goes through this check.
- **Wrong codes** count in the sign-in limit (per address, like wrong passwords) and in the **sign-in journal** of the Security page, which tells a wrong code from a wrong password. An account whose code was guessed wrong 10 times in 15 minutes refuses codes for a while. Turning it on or off, its reset, new recovery codes and the use of a recovery code are in the activity journal.
- **Require it** on the **Sign-in** page to make every account use it, members included: an account without it must set it up at its next sign-in before doing anything else (sessions already open stay open). You need it on your own account first, and it can then no longer be turned off.
- **Lost the app and the recovery codes?** An administrator resets it in **Settings → Accounts** with its own password, or from the machine: `docker compose run --rm hub user reset-2fa <username>` (see [Command line](configuration.md#accounts)).
- The **Sign-in** page lists which accounts have it on.

The secrets are stored in Postgres, encrypted with the hub's [secret key](#back-up-and-restore). Behind a reverse proxy, keep `HINOKO_TRUST_PROXY=true`, or every wrong code counts against the proxy's address.

## VPN mode

With VPN mode the hub runs a WireGuard interface; servers and your own devices reach it through the tunnel, and with `HINOKO_VPN_ONLY=true` the hub silently drops every connection from outside it. [VPN mode](vpn.md) explains how it works; in short:

1. In `.env`: `HINOKO_VPN_ENDPOINT=hinoko.example.com:51820` (the public address of the UDP port) and, for VPN only, `HINOKO_VPN_ONLY=true`. Keep `HINOKO_PORT=127.0.0.1:8080`. In VPN only, no reverse proxy goes in front of the hub (its connections do not come through the tunnel): skip Caddy, and open `80`/`443` only if this machine's [reverse proxy](#reverse-proxy) serves public project domains.
2. Every command now takes the VPN compose file too. To save typing, put it in `.env`: `COMPOSE_FILE=docker-compose.yml:docker-compose.vpn.yml`, then plain `docker compose …` uses both files.
3. Restart with `docker compose up -d`. This machine's agent reaches the hub over an internal Docker network, not the tunnel, and the internet (projects, terminal, deployment commands) over a second one, `agent-egress`: re-issue its token with `docker compose run --rm hub token rotate local --no-vpn` and put it in `.env`.

### Getting the WireGuard configs

Each config is printed **once** and holds the peer's private key, which the hub does not keep. Move it to its device, import it, then delete the copy.

**A server.** **Add a server** in the UI shows its config with the token; from a shell, `token create` prints the token and, below it, the server's config:

```sh
docker compose run --rm hub token create web-02
```

On that server, save the block from `[Interface]` to `PersistentKeepalive = 25` as `/etc/wireguard/hinoko.conf`, then:

```sh
apt install wireguard-tools        # or your distribution's package
chmod 600 /etc/wireguard/hinoko.conf
systemctl enable --now wg-quick@hinoko
wg show hinoko                     # "latest handshake" within a few seconds
```

Run the agent as in [Add a server](#add-a-server), with `HINOKO_HUB_URL=ws://10.73.0.1:8080/api/agent` (the hub's tunnel address; WireGuard already encrypts the traffic).

**A laptop.** The command writes only the config to its output, so redirect it to a file (`-T` keeps the explanations out of it):

```sh
docker compose run --rm -T hub vpn peer add laptop > laptop.conf
```

Copy it to the laptop (`scp server:hinoko/laptop.conf .`), delete it from the server, then in the WireGuard app (Windows, macOS) choose *Import tunnel(s) from file* and *Activate*; on Linux, `wg-quick up ./laptop.conf`. Open `http://10.73.0.1:8080`. To open [protected domains](vpn.md#protected-domains-in-the-tunnel) in VPN-only mode, the device also trusts the hub's root certificate (`vpn ca`), made once the [tunnel zones](vpn.md#tunnel-zones) are set.

**A phone.** Show the config as a QR code in the terminal and scan it from the WireGuard app (*+*, *Scan from QR code*):

```sh
docker compose run --rm -T hub vpn peer add phone > phone.conf
qrencode -t ansiutf8 < phone.conf  # package qrencode
rm phone.conf
```

**A lost config** cannot be shown again. For a device, `vpn peer remove <name>` then `vpn peer add <name>`; for a server, `token rotate <server>` issues a new token and a new config. `vpn peer list` shows every peer with its address.

## Update

On the hub machine (with `COMPOSE_FILE` set in VPN mode):

```sh
git fetch --tags
git checkout "$(git tag --list 'v*' --sort=-v:refname | head -n 1)"   # the latest release
docker compose pull
docker compose up -d
docker compose logs --tail 20 hub   # "hub listening"
```

Migrations run at start. A hub of 0.3.0 or earlier stored its secrets in clear. Its first start after the update encrypts them with a new key, kept in the new `hub` volume. [Keep a copy of that key](#back-up-and-restore). Then update the agents on the other servers by recreating the container with the image of the same release and the same settings:

```sh
docker rm -f hinoko-agent
docker run -d --name hinoko-agent ... ghcr.io/pmharquet/hinoko-agent:vX.Y.Z   # same command as when adding the server, with the new tag
```

The hub's own update (the **hinoko** project's deployment, or the commands above) does the same for the hub, the database and the agent of its machine.

Agents of 0.3.0 and older ran git as root. Newer ones run it as the repository's owner, who can't change the files root wrote. After updating from such a version, repair each git project once, as shown under "Permission denied" in [Troubleshooting](#troubleshooting). SSH keys mounted into the agent's container now serve only repositories of root's on a server without git. With git on the server, a fetch uses the keys of the repository's owner there, in their `~/.ssh`.

**Before updating agents that use `ws://` to a public address.** The UI generated that for a hub opened over `http://<public ip>:8080`. From this release on, such an agent refuses the connection and no longer connects, so the hub loses its terminal and file access to that server. Put the hub behind HTTPS and recreate the agent with a `wss://` `HINOKO_HUB_URL`. Until then, add `-e HINOKO_ALLOW_INSECURE_HUB=true` to its `docker run` before updating it. The token then crosses the network in clear. Agents on a private network, on the VPN or on the hub's own machine are not affected. A tunnel on a public IPv4 range (`HINOKO_VPN_ADDRESS`) needs the opt-in too.

## Verify the images

Check an image before installing or updating it, with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later and the [GitHub CLI](https://cli.github.com/):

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

Add `--format json` to the last command to print the SBOMs. The same commands check `hinoko-hub-vpn` and `hinoko-agent`. If one fails, the image was not published by hinoko's release workflow. Don't run it.

The release workflow signs every image without a stored key. Sigstore certifies the workflow's GitHub identity and records the signature in its public transparency log. Each image also has a build provenance attestation and one SPDX SBOM per architecture. The registry stores them next to the image. The provenance names the repository, commit and workflow run the image comes from. An SBOM lists the system packages of the image and the crates built into its binaries. It doesn't list the npm packages bundled into the web UI. These artifacts point to the image but are not part of its list of architectures. `docker buildx imagetools inspect ghcr.io/pmharquet/hinoko-hub:vX.Y.Z` shows only `linux/amd64` and `linux/arm64`. Images of 0.3.0 and earlier releases are not signed.

## Build from source

For a fork or a branch, build the images instead of pulling the release's: add `docker-compose.build.yml` last to the compose files, and list them in `.env` so that every `docker compose` command, hinoko's own update included, uses them:

```sh
COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml
# VPN mode: docker-compose.yml:docker-compose.vpn.yml:docker-compose.build.yml
# and, to build the VPN hub image: HINOKO_HUB_TARGET=hub-vpn
```

The first `docker compose up -d` compiles the hub and the agent, which takes several minutes on a small server. These images are named `hinoko-hub` and `hinoko-agent` locally, and `docker compose pull` skips them; every `up` builds them again (from cache when nothing changed). Other servers' agents can be built with `docker build --target agent -t hinoko-agent <repository>#<ref>` and started with `hinoko-agent` as the image.

## Back up and restore

This section is about hinoko's own data; projects have their [backups](#backups). Everything the hub knows lives in Postgres: accounts (with their two-factor secrets), tokens, metrics, the apps that sign in with hinoko and the keys that sign their ID tokens and, in VPN mode, the hub's WireGuard private key and the tunnel's certificate authority.

The **Hub database** section at the top of the **Backups** page backs it up now, or every day or every week, keeping the number of backups you choose:

- The hub's own agent (the `agent` service of the same Compose project) runs `pg_dump` inside the `db` container, so its version always matches the server's. It writes the dump to `/var/backups/hinoko/hub/` on the hub's machine (`HINOKO_BACKUP_DIR` on the agent for another folder), readable by root only. It checks the dump with `pg_restore --list` before keeping it: a dump that fails, or that `pg_restore` can't read, is deleted and never replaces a good one.
- It needs the hub's own agent connected and up to date, and the database served by the `db` service of hinoko's Compose project, as in the install above. A backup due while the agent is offline runs once it is back.
- After each automatic backup, the oldest automatic ones beyond the number kept are deleted; manual ones stay until deleted. The last 10 failed attempts stay in the history.
- The download button beside a backup asks for your password again, then saves the dump, a `pg_dump` custom-format file. The download is recorded in the activity journal.

The secret key is never part of a backup: keep it apart, as below. Without hinoko's backups, the same can be done by hand:

```sh
# the hub's secret key, once: it does not change
# with HINOKO_SECRET_KEY set in .env, keep that value instead
docker compose cp hub:/var/lib/hinoko/secret.key hinoko-secret.key

# back up (from the hinoko directory; add it to cron for a daily copy)
docker compose exec -T db pg_dump -U hinoko -Fc hinoko > hinoko-$(date +%F).dump
```

To restore a dump, from hinoko's backups or made by hand, run as root from the hinoko directory. It replaces the current data:

```sh
docker compose stop hub agent
docker compose exec -T db pg_restore -U hinoko -d hinoko --clean --if-exists < /var/backups/hinoko/hub/20260131-030000-<id>.dump
docker compose start hub agent
```

The hub encrypts its secrets in the database with its **secret key**. They are the two-factor secrets, the signing keys, the WireGuard key, the certificate authority's keys, and the URLs and tokens of the notification channels. The key is the file `/var/lib/hinoko/secret.key` in the `hub` volume, made on first start. When `HINOKO_SECRET_KEY` is set, its value is the key instead, and the one to keep. A key file left in the volume then decrypts nothing. The hub logs a warning when the two differ. A dump cannot be restored without it. With it, a dump gives every secret away. Keep the key apart from the dumps, in a password manager or on another machine. Keep the dumps safe too. They hold the accounts and the hashes of their passwords and tokens.

Restoring into the same install keeps the key in its volume. To restore on another hub, set its `HINOKO_SECRET_KEY` to the source hub's key. To move to a new machine, install as above with the same `POSTGRES_PASSWORD`. Set `HINOKO_SECRET_KEY` in `.env` to the content of the saved key file. Start only `db`, restore the dump, then start everything. Keep the same `HINOKO_VPN_ENDPOINT` (or update it, then rotate the configs) so the VPN peers keep working, and the same `HINOKO_PUBLIC_URL`, the issuer the apps that sign in with hinoko are configured with.

## Troubleshooting

- **The hub restarts in a loop**: `docker compose logs hub`. "migration … was previously applied but is missing" means the running image is older than the database: pull the release that matches the database (`docker compose pull`, then `docker compose up -d`), or rebuild it if you build from source.
- **An agent logs "refusing the clear-text connection"**: its `HINOKO_HUB_URL` is a `ws://` address that is not on a private network or the VPN. Use a `wss://` URL (HTTPS on the hub). `HINOKO_ALLOW_INSECURE_HUB=true` accepts the risk.
- **The hub stops at start about its secret key**: the database comes from a hub with another key, after a restored dump or a deleted `hub` volume. Set `HINOKO_SECRET_KEY` in `.env` to that hub's key, then run `docker compose up -d`. A lost key cannot be recovered, nor the secrets it encrypted. To start over with new secrets, delete the old ones, then start the hub:

  ```sh
  docker compose exec -T db psql -U hinoko hinoko -c "DELETE FROM secret_key_check; DELETE FROM user_totp; DELETE FROM recovery_codes; DELETE FROM oidc_keys; DELETE FROM tunnel_certificates; DELETE FROM tunnel_ca; DELETE FROM vpn_hub; DELETE FROM notification_channels"
  docker compose up -d
  ```

  Every account then sets up two-factor authentication again. Add the notification channels again. In VPN mode, every peer needs a new config (`token rotate`, or `vpn peer remove` then `add`), and devices trust the new root certificate (`vpn ca`).
- **An agent does not show up**: `docker logs hinoko-agent` on that server. A rejected token means it was revoked or rotated; "cannot reach hub" means a wrong `HINOKO_HUB_URL` or, in VPN mode, a tunnel that is down (`wg show hinoko`).
- **"The agent isn't allowed to read this folder" or no folders in the file browser**: the agent runs without the host's files. Recreate its container with `-v /:/host -e HINOKO_HOST_ROOT=/host` (see [Add a server](#add-a-server)).
- **"Docker isn't available" on a server's containers**: the agent cannot reach the Docker socket. Check that Docker runs there and that the agent has the server's root (`-v /:/host -e HINOKO_HOST_ROOT=/host`), or set `HINOKO_DOCKER_SOCKET` to the socket's path inside the agent's container.
- **The reverse proxy does not start**: the panel on the server's page says why. "Ports already in use" names what listens on 80 or 443 (`ss -ltnp 'sport = :80 or sport = :443'` on the server): stop it, then **Try again**. "Unavailable" means the agent has no Docker or no server root (see above). `docker logs hinoko-proxy` shows Caddy's own log.
- **A domain is not served over HTTPS**: its row says whether the proxy routes it and why not. A routed domain without a certificate usually has its DNS pointing elsewhere or port 80 closed: `docker logs hinoko-proxy` shows the failed challenges.
- **The UI is unreachable in VPN-only mode**: that is expected outside the tunnel (the connection is closed without an answer). Activate the device's tunnel and use `http://10.73.0.1:8080`.
- **The hub closes the connection without an answer while `HINOKO_PUBLIC_URL` is set**: the request named another host. Curl reports "Empty reply from server". Use the public URL, `localhost` through a tunnel, or the tunnel address in VPN mode. A reverse proxy in front must pass the visitor's `Host`, see [HTTPS with a reverse proxy](#https-with-a-reverse-proxy). An agent's `HINOKO_HUB_URL` must use one of those hosts too.
- **Check or a version switch fails, and git's message says "Permission denied"**: the file it names belongs to root. An agent of 0.3.0 or older wrote it, or someone ran `sudo git pull`. First stop what the owner runs in that folder, a CI runner for instance. Then, from the project's folder, as the owner of its `.git`:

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

  The first `find` gives git's own files back to the owner. The second `find` lists root's entries in the working tree, and `comm` keeps the files and folders git tracks. Untracked files keep their owner, a container's data among them. `find` never follows a symbolic link, so nothing behind a link in the folder changes. It also skips a file with a second hard link. The last `chown` would still follow a folder replaced by a link after `find` listed it. That is why the owner's processes stop first. When git's message then names another path, give it back the same way.
- **A git project shows "Not found" while its folder is there**: its `.git` belongs to root, but another user can rename or replace the folder. The folder or one above it is theirs, or others can write in one of them without the sticky bit. That user could swap in their own repository, so the agent doesn't run git there as root. Give the repository to that user. As them, from the project's folder, run `sudo chown "$(id -u):$(id -g)" .`, then the commands above with `owner=$(id -u):$(id -g)` as their first line. Otherwise let only root write in those folders: `sudo chmod go-w <folder>` on each one others can write in.
- **"Wrong setup token" when creating the first account**: copy the token from the hub's latest start with `docker compose logs hub | grep setup_token`. Each restart makes a new one.
- **The hub machine's agent cannot fetch or clone in VPN mode** (a timeout, or a name that does not resolve): its `docker-compose.vpn.yml` is older than 0.3.0 and keeps it on the internal network alone. Update the file (`git pull`, or fetch it from the release you run), then `docker compose up -d`; `docker compose exec agent git ls-remote https://github.com/pmharquet/hinoko.git HEAD` should print a commit, and `docker network inspect hinoko_agent-egress` should list the agent only.
- **A protected domain does not open inside the tunnel**: from the device, `nslookup <domain>` must answer `10.73.0.1`; if not, its WireGuard config lacks `DNS = 10.73.0.1` ([VPN mode](vpn.md#how-it-works)), or the domain is outside the [tunnel zones](vpn.md#tunnel-zones). A certificate warning means the device does not trust the [tunnel's root certificate](vpn.md#certificates) yet. `docker compose logs hub` saying the hub needs `NET_BIND_SERVICE` means it runs with an older `docker-compose.vpn.yml`. The project's **Sign-in protection** panel says when the hub cannot reach the server through the tunnel.
