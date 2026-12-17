#!/usr/bin/env bash
# Smoke test of the images: the stack of docker-compose.yml started like the
# install guide (docs/production.md), the setup, a sign-in, and a project domain protected
# by the hinoko sign-in, asked for through the server's reverse proxy with and
# without signing in. CI runs it on every pull request, then Playwright on the
# same stack (.github/workflows/ci.yml, "End-to-end").
#
#   .github/smoke/smoke.sh build   # builds hinoko-hub:smoke and hinoko-agent:smoke
#   .github/smoke/smoke.sh run     # starts the stack and runs the checks, then leaves it up
#   .github/smoke/smoke.sh logs    # the logs of the stack and of the proxy
#   .github/smoke/smoke.sh down    # removes the stack, its volumes and what it left on the host
#
# It needs bash, curl, jq and openssl, and a Linux Docker host without a
# hinoko reverse proxy of its own, whose ports 80 and 443 are free: the proxy
# listens there. A CI runner or a throwaway machine.
#
# Environment:
#   E2E_USERNAME, E2E_PASSWORD   the account the setup creates (Playwright signs
#                                in with it); `smoke` and a random password by default
#   SMOKE_PORT                   the hub's port on 127.0.0.1, 8080 by default
set -euo pipefail

cd "$(dirname "$0")/../.."

export COMPOSE_PROJECT_NAME=hinoko-smoke
export COMPOSE_FILE=docker-compose.yml:.github/smoke/compose.yml
export COMPOSE_PATH_SEPARATOR=:
port=${SMOKE_PORT:-8080}
export HINOKO_PORT=127.0.0.1:$port
export HINOKO_PUBLIC_URL=http://127.0.0.1:$port
hub=$HINOKO_PUBLIC_URL

username=${E2E_USERNAME:-smoke}
password=${E2E_PASSWORD:-}
# A name the hub takes for a public one, which no DNS resolves: curl is told
# where it is (--resolve).
domain=app.hinoko-smoke.test
other=other.hinoko-smoke.test
# The project's folder on the host, and the app its domain leads to: a Caddy
# that answers with the user the gate passes on.
folder=/tmp/hinoko-smoke
app=hinoko-smoke-app
app_port=18080
app_image=caddy:2.11.9
# Left by `run` in the proxy's folder: `down` only removes a proxy it started.
marker=/var/lib/hinoko/proxy/.hinoko-smoke

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
jar=$work/hub.cookies
gate_jar=$work/gate.cookies
: >"$work/env"

# Docker Compose, without the checkout's own .env.
compose() { docker compose --env-file "$work/env" "$@"; }

step() { printf '\n== %s\n' "$*"; }
ok() { printf 'ok: %s\n' "$*"; }
warn() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning title=Smoke test::$*"; else echo "WARN: $*" >&2; fi
}
fail() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error title=Smoke test::$*"; else echo "FAIL: $*" >&2; fi
  if [ -s "$work/body" ]; then
    echo "Last answer:" >&2
    head -c 2000 "$work/body" >&2
    echo >&2
  fi
  exit 1
}

# Runs a command until it succeeds, once a second, for at most $1 seconds.
wait_for() {
  local seconds=$1 what=$2
  shift 2
  for _ in $(seq "$seconds"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "$what: still not ready after ${seconds}s"
}

# A request to the hub with the session in $jar: prints the status, keeps the
# body in $work/body and the headers in $work/headers.
api() {
  local method=$1 path=$2 data=${3:-}
  local args=(-sS -o "$work/body" -D "$work/headers" -w '%{http_code}' -X "$method"
    -b "$jar" -c "$jar" -H "Origin: $hub")
  if [ -n "$data" ]; then args+=(-H 'Content-Type: application/json' --data "$data"); fi
  curl "${args[@]}" "$hub$path"
}

# A request through the reverse proxy, to $domain unless the URL names another
# host. Trusts any certificate: they come from the proxy's own authority.
site() {
  local url=$1
  shift
  local host=${url#*://}
  host=${host%%/*}
  curl -sS -k -o "$work/body" -D "$work/headers" -w '%{http_code}' \
    --resolve "$host:443:127.0.0.1" --resolve "$host:80:127.0.0.1" "$@" "$url"
}

header() { grep -i "^$1:" "$work/headers" | tail -n 1 | cut -d' ' -f2- | tr -d '\r'; }

expect() {
  local got=$1 want=$2 what=$3
  [ "$got" = "$want" ] || fail "$what: expected $want, got $got"
  ok "$what ($got)"
}

# Whether server `local` is online: its id in $server.
server_online() {
  [ "$(api GET /api/servers)" = 200 ] &&
    server=$(jq -er '.[] | select(.name == "local" and .online) | .id' "$work/body")
}

# Whether the proxy is running what it was last asked for.
proxy_running() {
  [ "$(api GET "/api/servers/$server/proxy")" = 200 ] &&
    jq -e '.status.state == "running" and .status.error == null and (.applying | not)' "$work/body"
}

# Whether the proxy stopped trying: it failed and waits to be asked again.
proxy_failed() {
  [ "$(api GET "/api/servers/$server/proxy")" = 200 ] &&
    jq -e '.status.state == "failed" and (.applying | not)' "$work/body"
}

# What listens on ports 80 and 443 of the host, with the process when allowed.
ports() {
  command -v ss >/dev/null || return 0
  { sudo -n ss -ltnp 2>/dev/null || ss -ltn; } | grep -E 'State|:(80|443)\b' || true
}

# What already listens on ports 80 or 443, one line each, with the process
# when allowed. Some GitHub runners run a service of their own on
# 127.0.0.2:443, and the proxy, on the host's network, cannot bind 443 then.
ports_held() {
  command -v ss >/dev/null || return 0
  { sudo -n ss -ltnpH 2>/dev/null || ss -ltnH; } | awk '$4 ~ /:(80|443)$/' | tr -s ' ' || true
}

# Enables the proxy and waits until it runs.
enable_proxy() {
  expect "$(api PUT "/api/servers/$server/proxy" '{"enabled": true}')" 200 "enable the reverse proxy"
  for _ in $(seq 180); do
    if proxy_running >/dev/null 2>&1; then
      ok "the reverse proxy runs"
      return 0
    fi
    if proxy_failed >/dev/null 2>&1; then break; fi
    sleep 1
  done
  ports
  fail "the reverse proxy does not run"
}

# Whether the gate sends a visitor without a gate session to the hub.
gated() { [ "$(site "https://$domain/")" = 302 ]; }

# Whether the gate session in $gate_jar no longer lets the visitor through.
signed_out() { [ "$(site "https://$domain/page" -b "$gate_jar")" = 302 ]; }

build() {
  docker build --target hub -t hinoko-hub:smoke .
  docker build --target agent -t hinoko-agent:smoke .
}

run() {
  for tool in curl jq openssl docker; do
    command -v "$tool" >/dev/null || fail "$tool is missing"
  done
  docker image inspect hinoko-hub:smoke hinoko-agent:smoke >/dev/null 2>&1 ||
    fail "build the images first: .github/smoke/smoke.sh build"
  if docker container inspect hinoko-proxy >/dev/null 2>&1; then
    fail "a hinoko-proxy container already runs on this Docker host: run the smoke test on another one"
  fi
  if [ -z "$password" ]; then password=$(openssl rand -hex 16); fi

  step "Start the database and the hub"
  compose up -d db hub
  wait_for 120 "the hub" curl -fsS "$hub/healthz"
  ok "the hub answers on $hub"

  step "Add the local agent, as the install guide does"
  local token
  token=$(compose run --rm -T hub token create local | grep -oE 'hk_[0-9a-f]{64}' | head -n 1) || true
  [ -n "$token" ] || fail "the hub issued no agent token"
  HINOKO_AGENT_TOKEN=$token compose up -d agent
  ok "token issued, agent started"

  step "Setup"
  local setup_token
  setup_token=$(compose logs hub | tr -d '\033' | sed -E 's/\[[0-9;]*m//g' |
    grep -oE 'setup_token=[0-9a-f]{32}' | tail -n 1 | cut -d= -f2) || true
  [ -n "$setup_token" ] || fail "no setup token in the hub's logs"
  local account
  account=$(jq -nc --arg u "$username" --arg p "$password" '{username: $u, password: $p}')
  expect "$(api POST /api/auth/setup "$(jq -c '. + {token: "0"}' <<<"$account")")" 403 "setup with a wrong token is refused"
  expect "$(api POST /api/auth/setup "$(jq -c --arg t "$setup_token" '. + {token: $t}' <<<"$account")")" 200 "setup creates the account"
  expect "$(api POST /api/auth/setup "$(jq -c --arg t "$setup_token" '. + {token: $t}' <<<"$account")")" 403 "the setup token works once"

  step "Sign-in"
  expect "$(api POST /api/auth/logout)" 204 "sign out"
  expect "$(api GET /api/me)" 401 "signed out, the API refuses"
  expect "$(api POST /api/auth/login "$(jq -c '.password = "wrong password"' <<<"$account")")" 401 "a wrong password is refused"
  expect "$(api POST /api/auth/login "$account")" 200 "sign in"
  expect "$(api GET /api/me)" 200 "signed in, the API answers"
  [ "$(jq -r .username "$work/body")" = "$username" ] || fail "signed in as $(jq -r .username "$work/body")"

  step "The local agent"
  wait_for 60 "server local" server_online
  ok "server local is online ($server)"

  step "A project, its domain and the reverse proxy"
  compose exec -T agent mkdir -p "/host$folder" "/host$(dirname "$marker")"
  compose exec -T agent touch "/host$marker"
  expect "$(api POST /api/projects "$(jq -nc --arg s "$server" --arg p "$folder" '{server_id: $s, path: $p, name: "smoke"}')")" 201 "add a project"
  local project
  project=$(jq -r .id "$work/body")
  local held
  held=$(ports_held)
  if [ -n "$held" ]; then
    # Every step from here goes through the proxy.
    warn "ports 80 or 443 are taken before the reverse proxy starts, so the steps through it are skipped: $(paste -sd ';' <<<"$held")"
    printf '\nSmoke test passed without the reverse proxy. The stack is still up at %s; remove it with: %s down\n' "$hub" "$0"
    return 0
  fi
  docker rm -f "$app" >/dev/null 2>&1 || true
  docker run -d --name "$app" --network host "$app_image" \
    caddy respond --listen "127.0.0.1:$app_port" --body 'user={http.request.header.X-Hinoko-User}' >/dev/null
  enable_proxy
  expect "$(api POST "/api/projects/$project/domains" "$(jq -nc --arg d "$domain" --argjson p "$app_port" '{hostnames: $d, port: $p}')")" 201 "add $domain, to port $app_port"
  expect "$(api PUT "/api/projects/$project/gate" '{"enabled": true, "open_paths": ["/open"]}')" 200 "protect the project with the sign-in"
  wait_for 60 "the sign-in protection of $domain" gated

  step "Through the reverse proxy"
  local status
  status=$(site "https://$other/") || true
  expect "$status" 000 "a name not routed gets no answer"
  expect "$(site "http://$domain/page")" 308 "HTTP goes to HTTPS"
  [ "$(header location)" = "https://$domain/page" ] || fail "HTTP redirects to $(header location)"
  expect "$(site "https://$domain/page?a=1")" 302 "a page without signing in goes to the hub"
  local entry
  entry=$(header location)
  case "$entry" in
    "$hub/api/gate/authorize?url="*) ok "to $hub/api/gate/authorize" ;;
    *) fail "the gate sends visitors to $entry" ;;
  esac
  expect "$(site "https://$domain/page" -X POST)" 401 "a form without signing in is refused"
  expect "$(site "https://$domain/open/health")" 200 "an open path needs no sign-in"
  [ "$(cat "$work/body")" = "user=" ] || fail "the open path got a user: $(cat "$work/body")"

  step "Sign in through the hub"
  local callback
  expect "$(curl -sS -o "$work/body" -D "$work/headers" -w '%{http_code}' -b "$jar" "$entry")" 302 "the signed-in hub sends the visitor back"
  callback=$(header location)
  case "$callback" in
    "https://$domain/.hinoko/callback?code="*) ok "with a code, to the domain's callback" ;;
    *) fail "the hub sends the visitor to $callback" ;;
  esac
  expect "$(site "$callback" -c "$gate_jar")" 302 "the callback signs the visitor in"
  [ "$(header location)" = "/page?a=1" ] || fail "the callback goes back to $(header location)"
  grep -q '__Host-hinoko-gate' "$gate_jar" || fail "the callback set no gate cookie"
  expect "$(site "https://$domain/page?a=1" -b "$gate_jar")" 200 "signed in, the page answers"
  [ "$(cat "$work/body")" = "user=$username" ] || fail "the app got $(cat "$work/body")"
  ok "the app gets the user: $username"
  expect "$(site "$callback" -b "$gate_jar")" 403 "a code works once"

  step "Sign out"
  expect "$(api POST /api/auth/logout)" 204 "sign out of the hub"
  wait_for 30 "the end of the gate session" signed_out
  ok "signing out of the hub ends the domain's session"

  printf '\nSmoke test passed. The stack is still up at %s; remove it with: %s down\n' "$hub" "$0"
}

logs() {
  compose logs --no-color --timestamps || true
  for container in hinoko-proxy "$app"; do
    echo "== $container"
    docker logs --timestamps --tail 300 "$container" 2>&1 || true
  done
  echo "== listening on ports 80 and 443"
  ports
}

down() {
  # The agent first: it would start the proxy again. Then the proxy and the
  # folders on the host, only those of a `run` (the marker says so), through
  # the agent's image, which mounts the host's root.
  compose stop agent 2>/dev/null || true
  host() { compose run --rm -T --no-deps --entrypoint "$1" agent "${@:2}"; }
  if host test -e "/host$marker" 2>/dev/null; then
    docker rm -f hinoko-proxy >/dev/null 2>&1 || true
    host rm -rf "/host$(dirname "$marker")" "/host$folder"
  fi
  docker rm -f "$app" >/dev/null 2>&1 || true
  compose down -v --remove-orphans
}

case "${1:-}" in
  build | run | logs | down) "$1" ;;
  *)
    echo "usage: $0 build|run|logs|down" >&2
    exit 2
    ;;
esac
