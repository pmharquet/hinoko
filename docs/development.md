# Development

You need Docker. Rust stable and Node 22 are needed only to run the checks outside Docker.

## Run the dev stack

1. Start the stack:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
   ```

2. Read the setup token in the hub's logs:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.dev.yml logs hub | grep setup_token
   ```

3. Open http://localhost:5173 and create your account with the setup token. Each restart of the hub makes a new token until the account exists.

Ctrl+C stops the stack. `docker compose up -d` goes back to the release images, pulled from GHCR. See [Releases](#releases).

### What runs

Everything runs in Docker with live reload. No image is rebuilt when the code changes.

| Service | What it runs | On a change |
| --- | --- | --- |
| `web` | Vite on http://localhost:5173. It proxies `/api`, `/oidc` and `/.well-known` to the hub. | Hot module reload. |
| `hub` | `cargo run` in a Rust image. | A change of `crates/hub` or `crates/protocol` is synced into the container, which rebuilds and restarts in about 4 seconds. |
| `agent` | `cargo run` in a Rust image. | The same, for `crates/agent` and `crates/protocol`. |

- Cargo's target folder is kept in a volume per service. Only the first start compiles everything.
- A change of `crates/protocol` regenerates the TypeScript types in `web/src/api/types`.
- A change of `Cargo.lock` or `web/package-lock.json` rebuilds the matching image.

### The dev server

The agent reports as server `dev`. Its token is rotated at each start.

- Its server files are a Docker volume. It holds a clone of hinoko at `/srv/hinoko-dev`, the built-in **hinoko** project.
- Deployment commands run in the agent's container, with its tools: git and cargo, no docker.
- The machine's Docker socket is mounted where a server's would be, at `/host/var/run/docker.sock`. The **Logs** page and the containers of server `dev` are the stack's own, such as `hinoko-hub-1` and `hinoko-web-1`.

To try another git project, clone a public repository into `/srv`, then add it as an existing project:

```sh
docker exec hinoko-agent-1 git clone <url> /host/srv/<name>
```

To try a folder without git, create it, then add it:

```sh
docker exec hinoko-agent-1 mkdir -p /host/srv/<name>
```

A project's containers are those whose Compose working directory is the project's folder, read from the label `com.docker.compose.project.working_dir`. With Docker Desktop, that label is a path of your machine. To see containers on a project's page, start one with the label yourself. For the built-in project:

```sh
docker run -d --rm --name hinoko-demo \
  --label com.docker.compose.project.working_dir=/srv/hinoko-dev \
  busybox sh -c 'while true; do date; sleep 1; done'
```

### Sign in with hinoko

To try [sign in with hinoko](oidc.md):

1. Set `HINOKO_PUBLIC_URL=http://localhost:5173` in `.env`.
2. Recreate the hub:

   ```sh
   docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d hub
   ```

Browsers use the issuer, `http://localhost:5173`. An app running in a container reaches the hub at `http://hub:8080` on the `hinoko_default` network.

[Protected domains](production.md#protected-domains) need a real server. The reverse proxy serves public names with Let's Encrypt certificates, and it refuses names such as `*.localhost`.

## Docs site

The docs site is built with [Starlight](https://starlight.astro.build) from `README.md` and `docs/*.md`, which stay its only source. It runs in the dev stack only with the `docs` profile:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile docs up --watch
```

It serves http://localhost:4321/hinoko/, which reloads on a change of `docs/`, `README.md` or `site/`.

- Each file's first line, `# Title`, is the page's title. `README.md` is the home page.
- Link to another page with a relative link, `vpn.md#tunnel-zones`. The site turns it into a link of its own, and links to the repository's other files into links to GitHub.
- The sidebar lists the sections of each page in `site/astro.config.mjs`. Add a section there when you add a `##` heading worth a link.
- The theme takes the colours and fonts of the UI, in `site/src/styles/hinoko.css`.
- The site is in English only. A language is one more entry of `locales` in `site/astro.config.mjs`, and its untranslated pages show the English text.

Pushing a release tag publishes it to https://pmharquet.github.io/hinoko/ through `.github/workflows/docs.yml`. To publish the docs of a release again, run **Actions › Docs › Run workflow** from `dev`, with its tag.

## Checks

These are the checks of the CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                 # also regenerates web/src/api/types
npm --prefix web run lint
npm --prefix web run check:locales     # same keys, plurals and placeholders in every locale, no repeated sentence
npm --prefix web test                  # the locale and audit checks, the links to the docs
npm --prefix web run build
npm --prefix web run check:size        # gzip size of the build against web/size-budget.json
npm --prefix web run check:audit       # known vulnerabilities in the packages the UI ships
cargo deny --all-features check advisories licenses sources
.github/scripts/check-migrations.sh    # no migration of origin/dev changed, all LF
```

Install `cargo deny` first with `cargo install cargo-deny --locked`.

CI also runs these on every pull request:

- `cargo build -p <crate>` for each crate. A workspace build unifies the features of shared dependencies, which can hide a crate that does not build alone.
- The migration check, against the pull request's base branch.
- The build of the arm64 images, when the pull request changes the `Dockerfile` or `Cargo.lock`.
- The [smoke test](#smoke-test) and Playwright, on the images of the pull request.

### Tests that need Postgres

They are marked `#[ignore]`. Point `DATABASE_URL` at a server where the user may create databases. Each test gets its own. For example, with a throwaway container:

```sh
docker run -d --rm --name hinoko-test-db -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:18-alpine
DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres cargo test --workspace -- --include-ignored
docker stop hinoko-test-db
```

One agent test needs a real Docker. Set `HINOKO_TEST_CONTAINER` to the name of a running container to run it.

### Size budget

`check:size` fails when a total is over its budget. CI writes the sizes and the largest files to the job's summary.

A budget is the size when it was set, plus about 10 %. Raise it in the pull request that needs it, and say why there.

### Dependencies

| Check | Fails on | When it can't be fixed yet |
| --- | --- | --- |
| `cargo deny` | A RustSec advisory, a license outside the allowed list, or a crate from another source than crates.io. | Add the advisory to the `ignore` list of `deny.toml`, with its reason. |
| `check:audit` | An advisory of the packages the UI ships that is missing from `web/audit-ignore.json`. It skips the build tools. | Add `{ "id": "GHSA-…", "reason": "…" }` to `web/audit-ignore.json`. |

`check:audit` warns about an entry `npm audit` no longer reports.

CI runs both checks in `.github/workflows/dependencies.yml` on every pull request and every Monday. A new advisory can concern a package nobody changed.

Dependabot opens one pull request per ecosystem against `dev` every Monday. It covers crates, npm packages, actions and base images, and leaves out major versions. Upgrade those by hand. Its settings are in `.github/dependabot.yml`.

Actions stay pinned by commit SHA, and base images by digest. The Pins job of `.github/workflows/dependencies.yml` checks them.

## Smoke test

The "End-to-end" job of CI runs the images of each pull request together. To run it yourself, use a Linux machine with Docker, bash, curl, jq and openssl, whose ports 80 and 443 are free:

```sh
.github/smoke/smoke.sh build   # the hub and agent images of the checkout
E2E_PASSWORD=$(openssl rand -hex 16) .github/smoke/smoke.sh run
.github/smoke/smoke.sh down
```

`run` does the following:

1. It starts `docker-compose.yml` like the quick start, with the hub on port 8080. `SMOKE_PORT` sets another port.
2. It creates the account `smoke` with the setup token and signs in.
3. On the local agent, it adds a project, a domain that leads to a small app, and the sign-in protection. The agent's reverse proxy gets its certificates from its own authority, through `HINOKO_PROXY_LOCAL_CA`.
4. It asks for the domain through the proxy. Without a sign-in, the visitor goes to the hub's sign-in. Signed in, the app answers with the user's name.

When ports 80 or 443 are already taken before the proxy starts, steps 3 and 4 stop at the project. The job passes with a warning that names what holds them. Some GitHub runners run a service of their own on `127.0.0.2:443`.

The stack stays up. `down` removes it with the proxy and its folder.

Playwright then signs in and opens the main pages in German and Japanese, on the same stack. It fails on a console error, and on a page or a text wider than its box:

```sh
cd web
npx playwright install chromium   # once
E2E_URL=http://127.0.0.1:8080 E2E_USERNAME=smoke E2E_PASSWORD=<password> npm run test:e2e
```

Without `E2E_URL`, it opens the dev stack on http://localhost:5173. Sign in there with your own account.

## Releases

Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`.

1. It refuses a tag that differs from the workspace version in `Cargo.toml`.
2. It builds the `hub`, `hub-vpn` and `agent` targets of the `Dockerfile` for amd64 and arm64.
3. It publishes `ghcr.io/pmharquet/hinoko-hub`, `hinoko-hub-vpn` and `hinoko-agent`, tagged `vX.Y.Z` only.
4. It signs each image with keyless cosign, through the workflow's GitHub identity. It also attests an SBOM per architecture and the build provenance, stored in GHCR next to the image. [Verify the images](production.md#verify-the-images) shows how to check them.

To publish an existing tag again, or a tag made before the workflow existed, run the workflow by hand from `dev`: **Actions › Release › Run workflow**, with the tag.

Before a release:

- Bump the image tags of `docker-compose.yml` and `docker-compose.vpn.yml` with the version of `Cargo.toml`. A unit test fails otherwise.
- The proxy's Caddy image is pinned by digest, as `DEFAULT_IMAGE` in `crates/agent/src/proxy.rs`. Dependabot does not move it. To move to a new Caddy release, set the new tag and its index digest. `docker buildx imagetools inspect caddy:<version>` prints it, on the `Digest:` line of the index. Then update the same reference in `docs/production.md`, and the version in `docs/configuration.md` and `crates/agent/src/main.rs`.

Good to know:

- The first publish creates the three packages private. Make each one public once, under the package's settings, **Danger zone › Change visibility**. Otherwise installs and updates fail with `denied`. If a package already exists, give the repository write access in its settings.
- Docker builds are cached under the scopes `<target>-<arch>`. CI writes them on pushes to `dev`, for amd64. The release workflow reads them.
- Until a tag's images are published, `docker compose up` from a checkout of that tag fails with `manifest unknown`.

## Layout

| Path | Contents |
| --- | --- |
| `crates/hub` | Axum server: REST API, WebSockets, auth, metrics storage, CLI, VPN. Modules are grouped by domain in folders of `src/`: `accounts/`, `agents/`, `ai/`, `alerts/`, `backups/`, `domains/`, `http/`, `mcp/`, `oidc/`, `projects/`, `protection/`, `proxy/`, `servers/`, `vpn/`, `workspaces/`. |
| `crates/hub/migrations` | SQLx migrations, applied at start. Never edit one that is applied. |
| `crates/agent` | Collects facts and metrics with sysinfo and streams them to the hub. Browses folders and runs git for projects. |
| `crates/protocol` | Types shared by the hub and the agent, exported to TypeScript with ts-rs |
| `web/src` | React app built with Vite, TanStack Router and Query, and Tailwind: the `api/` client and generated types, `pages/`, `overview/`, `components/`, the `i18n/` setup |
| `web/src/locales` | UI messages, one file per locale. `en.json` types the keys. |
| `web/e2e` | Playwright tests of the UI. See [Smoke test](#smoke-test). |
| `.github/smoke` | The smoke test's script and its Compose file |
| `docs` | The docs, in Markdown. See [Docs site](#docs-site). |
| `site` | The docs site, built from `README.md` and `docs` |

The contribution workflow and the project's rules are in [AGENTS.md](../AGENTS.md).
