# Development

Requirements: Docker. Rust stable and Node 22 only to run the checks locally.

## Run

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

Everything runs in Docker with live reload; no image is rebuilt on code changes.

- **web**: Vite on http://localhost:5173 with hot module reload, proxying `/api`, `/oidc` and `/.well-known` to the hub.
- On a fresh database, the first visit asks for the setup token in the hub's logs: `docker compose -f docker-compose.yml -f docker-compose.dev.yml logs hub | grep setup_token`. Each hub restart makes a new one until the account exists.
- To try [sign in with hinoko](oidc.md), set `HINOKO_PUBLIC_URL=http://localhost:5173` in `.env` and recreate the hub (`docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d hub`). An app running in a container reaches the hub at `http://hub:8080` on the `hinoko_default` network, while browsers use the issuer. [Protected domains](production.md#protected-domains) need a real server: the reverse proxy serves public names with Let's Encrypt certificates, and names such as `*.localhost` are not accepted as domains.
- **hub** and **agent**: `cargo run` in a Rust image. A change in their crate is synced into the container, which rebuilds incrementally and restarts (about 4 s). Cargo's target dir is kept in a volume per service, so only the first start compiles everything.
- The agent reports as server `dev`, with a token rotated at each start. Its server files are a volume holding a clone of hinoko at `/srv/hinoko-dev`, the built-in project; clone a public repository into `/srv` (`docker exec hinoko-agent-1 git clone <url> /host/srv/<name>`) and add it as an existing project to try others, or create a folder there (`docker exec hinoko-agent-1 mkdir -p /host/srv/<name>`) to try a folder without git. Deployment commands run in the agent's container there, with its tools (git, cargo; no docker).
- The machine's Docker socket is mounted in the agent where a server's would be (`/host/var/run/docker.sock`), so the **Logs** page and the containers of server `dev` are the stack's own (`hinoko-hub-1`, `hinoko-web-1`…). A project's containers are those whose Compose working directory (label `com.docker.compose.project.working_dir`) is the project's folder; with Docker Desktop that label is a path of your machine, so to see containers on a project's page, start one carrying the label yourself, e.g. `docker run -d --rm --name hinoko-demo --label com.docker.compose.project.working_dir=/srv/hinoko-dev busybox sh -c 'while true; do date; sleep 1; done'` for the built-in project.
- A change in `crates/protocol` regenerates the TypeScript types in `web/src/api/types`.
- A change to `Cargo.lock` or `web/package-lock.json` rebuilds the matching image.

Ctrl+C stops the stack; `docker compose up -d` goes back to the production images (the release's, pulled from GHCR: see [Releases](#releases)).

## Checks

The same as the CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # also regenerates web/src/api/types
npm --prefix web run lint
npm --prefix web run check:locales   # same keys, plural forms and placeholders in every locale, no repeated sentence; warns about long messages
npm --prefix web test                # the locale and audit checks, the links to the docs
npm --prefix web run build
npm --prefix web run check:size      # gzip size of the build against web/size-budget.json
npm --prefix web run check:audit     # known vulnerabilities in the packages the UI ships
cargo deny --all-features check advisories licenses sources   # install it first: cargo install cargo-deny --locked
.github/scripts/check-migrations.sh  # no migration of origin/dev changed, all LF
```

CI also runs these on every pull request:

- `cargo build -p <crate>` for each crate. A workspace build unifies the features of shared dependencies and can hide a crate that does not build alone.
- The migration check above, against the pull request's base branch.
- The build of the arm64 images, when the pull request changes the `Dockerfile` or `Cargo.lock`.
- The [smoke test](#smoke-test) and Playwright, on the images of the pull request.

`check:size` fails when a total is over its budget. CI writes the sizes and the largest files to the job's summary. A budget is the size when it was set, plus about 10 %. Raise it in the pull request that needs it, and say why there.

`cargo deny` checks the Rust dependencies against `deny.toml`. It fails on a RustSec advisory, on a license outside the allowed list, and on a crate from another source than crates.io. An advisory that can't be fixed yet goes in the `ignore` list of `deny.toml`, with its reason.

`check:audit` runs `npm audit` on the packages the UI ships, not on its build tools. It fails on an advisory missing from `web/audit-ignore.json`. An advisory that can't be fixed yet goes in that file with its reason, as `{ "id": "GHSA-…", "reason": "…" }`. The check warns about an entry npm audit no longer reports.

CI runs both checks in `.github/workflows/dependencies.yml` on every pull request and every Monday. A new advisory can concern a package nobody changed.

Dependabot opens one pull request per ecosystem against `dev` every Monday, for crates, npm packages, actions and base images. It leaves out major versions. Those are upgraded by hand. Its settings are in `.github/dependabot.yml`. Actions stay pinned by commit SHA and base images by digest. The Pins job of `.github/workflows/dependencies.yml` checks them.

Tests that need Postgres are marked `#[ignore]`. To run them, point `DATABASE_URL` at a server where the user may create databases (each test gets its own), for example a throwaway container:

```sh
docker run -d --rm --name hinoko-test-db -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:18-alpine
DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres cargo test --workspace -- --include-ignored
docker stop hinoko-test-db
```

## Smoke test

The "End-to-end" job of CI runs the images of each pull request together. To run it yourself, on a Linux machine with Docker, bash, curl, jq and openssl, whose ports 80 and 443 are free:

```sh
.github/smoke/smoke.sh build   # the hub and agent images of the checkout
E2E_PASSWORD=$(openssl rand -hex 16) .github/smoke/smoke.sh run
.github/smoke/smoke.sh down
```

`run` starts `docker-compose.yml` like the quick start, with the hub on port 8080. `SMOKE_PORT` sets another port. It creates the account `smoke` with the setup token and signs in. On the local agent, it adds a project, a domain that leads to a small app, and the sign-in protection. The agent's reverse proxy gets its certificates from its own authority (`HINOKO_PROXY_LOCAL_CA`). The script then asks for the domain through the proxy. Without signing in, the visitor goes to the hub's sign-in. Signed in, the app answers with the user's name. The stack stays up, and `down` removes it with the proxy and its folder.

Playwright then signs in and opens the main pages in German and Japanese, on the same stack. It fails on a console error, and on a page or a text wider than its box:

```sh
cd web
npx playwright install chromium   # once
E2E_URL=http://127.0.0.1:8080 E2E_USERNAME=smoke E2E_PASSWORD=<password> npm run test:e2e
```

Without `E2E_URL`, it opens the development stack on http://localhost:5173. Sign in there with your own account.

## Releases

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds the `hub`, `hub-vpn` and `agent` targets of the Dockerfile for amd64 and arm64 and publishes `ghcr.io/pmharquet/hinoko-hub`, `hinoko-hub-vpn` and `hinoko-agent`, tagged `vX.Y.Z` only. It refuses a tag that differs from the workspace version in `Cargo.toml`. To publish an existing tag again (or one made before the workflow existed), run it by hand from `dev`: Actions > Release > Run workflow, with the tag.

- The compose files reference the images at the workspace version: bump `docker-compose.yml` and `docker-compose.vpn.yml` with `Cargo.toml` (a unit test fails otherwise).
- The proxy's Caddy image is pinned by digest (`DEFAULT_IMAGE` in `crates/agent/src/proxy.rs`), which Dependabot does not move. When moving to a new Caddy release, set the new tag and its index digest (`docker buildx imagetools inspect caddy:<version>`, the `Digest:` line of the index), then update the same reference in `docs/production.md`, and the version in `docs/configuration.md` and `crates/agent/src/main.rs`.
- The first publish creates the three packages private. Make each one public once (package settings > Danger zone > Change visibility), or installs and updates fail with `denied`. If a package already exists, give the repository write access in its settings.
- Docker builds are cached under the scopes `<target>-<arch>`: CI writes them on pushes to `dev` (amd64), the release workflow reads them.
- The publish job signs each image with keyless cosign, through the workflow's GitHub identity. It also attests an SBOM per architecture and the build provenance, stored in GHCR next to the image. [Verify the images](production.md#verify-the-images) shows how to check them.
- Until a tag's images are published, `docker compose up` from a checkout of that tag fails with `manifest unknown`.

## Layout

| Path | Contents |
| --- | --- |
| `crates/hub` | Axum server: REST API, WebSockets, auth, metrics storage, CLI, VPN |
| `crates/hub/migrations` | SQLx migrations, applied at start; never edit an applied one |
| `crates/agent` | collects facts and metrics with sysinfo, streams them to the hub; browses folders and runs git for projects |
| `crates/protocol` | types shared by hub and agent, exported to TypeScript with ts-rs |
| `web/src` | React app: `api/` client and generated types, `pages/`, `overview/`, `components/`, `i18n/` setup |
| `web/src/locales` | UI messages, one file per locale; `en.json` types the keys |
| `web/e2e` | Playwright tests of the UI (see [Smoke test](#smoke-test)) |
| `.github/smoke` | the smoke test's script and its Compose file |

Contribution workflow and project rules: [AGENTS.md](../AGENTS.md).
