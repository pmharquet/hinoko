# Development

Requirements: Docker. Rust stable and Node 22 only to run the checks locally.

## Run

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

Everything runs in Docker with live reload; no image is rebuilt on code changes.

- **web**: Vite on http://localhost:5173 with hot module reload, proxying `/api`, `/oidc` and `/.well-known` to the hub.
- To try [sign in with hinoko](oidc.md), set `HINOKO_PUBLIC_URL=http://localhost:5173` in `.env` and recreate the hub (`docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d hub`). An app running in a container reaches the hub at `http://hub:8080` on the `hinoko_default` network, while browsers use the issuer. [Protected domains](production.md#protected-domains) need a real server: the reverse proxy serves public names with Let's Encrypt certificates, and names such as `*.localhost` are not accepted as domains.
- **hub** and **agent**: `cargo run` in a Rust image. A change in their crate is synced into the container, which rebuilds incrementally and restarts (about 4 s). Cargo's target dir is kept in a volume per service, so only the first start compiles everything.
- The agent reports as server `dev`, with a token rotated at each start. Its server files are a volume holding a clone of hinoko at `/srv/hinoko-dev`, the built-in project; clone a public repository into `/srv` (`docker exec hinoko-agent-1 git clone <url> /host/srv/<name>`) and add it as an existing project to try others, or create a folder there (`docker exec hinoko-agent-1 mkdir -p /host/srv/<name>`) to try a folder without git. Deployment commands run in the agent's container there, with its tools (git, cargo; no docker).
- The machine's Docker socket is mounted in the agent where a server's would be (`/host/var/run/docker.sock`), so the **Logs** page and the containers of server `dev` are the stack's own (`hinoko-hub-1`, `hinoko-web-1`…). A project's containers are those whose Compose working directory (label `com.docker.compose.project.working_dir`) is the project's folder; with Docker Desktop that label is a path of your machine, so to see containers on a project's page, start one carrying the label yourself, e.g. `docker run -d --rm --name hinoko-demo --label com.docker.compose.project.working_dir=/srv/hinoko-dev busybox sh -c 'while true; do date; sleep 1; done'` for the built-in project.
- A change in `crates/protocol` regenerates the TypeScript types in `web/src/api/types`.
- A change to `Cargo.lock` or `web/package-lock.json` rebuilds the matching image.

Ctrl+C stops the stack; `docker compose up -d --build` goes back to the production images.

## Checks

The same as the CI:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # also regenerates web/src/api/types
npm --prefix web run lint
npm --prefix web run check:locales   # same keys, plural forms and placeholders in every locale
npm --prefix web run build
```

Tests that need Postgres are marked `#[ignore]`. To run them, point `DATABASE_URL` at a server where the user may create databases (each test gets its own), for example a throwaway container:

```sh
docker run -d --rm --name hinoko-test-db -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=test postgres:18-alpine
DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres cargo test --workspace -- --include-ignored
docker stop hinoko-test-db
```

## Layout

| Path | Contents |
| --- | --- |
| `crates/hub` | Axum server: REST API, WebSockets, auth, metrics storage, CLI, VPN |
| `crates/hub/migrations` | SQLx migrations, applied at start; never edit an applied one |
| `crates/agent` | collects facts and metrics with sysinfo, streams them to the hub; browses folders and runs git for projects |
| `crates/protocol` | types shared by hub and agent, exported to TypeScript with ts-rs |
| `web/src` | React app: `api/` client and generated types, `pages/`, `overview/`, `components/`, `i18n/` setup |
| `web/src/locales` | UI messages, one file per locale; `en.json` types the keys |

Contribution workflow and project rules: [AGENTS.md](../AGENTS.md).
