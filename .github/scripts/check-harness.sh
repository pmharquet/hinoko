#!/usr/bin/env bash
# Checks an image of the harness of AI workspaces (Dockerfile, `harness`):
# it runs as its own user with no setuid program, every CLI starts, a tmux session outlives the
# terminal that opened it, and the git token goes to the workspace's host
# alone.
#
#   .github/scripts/check-harness.sh <image>
set -euo pipefail

image=${1:?usage: check-harness.sh <image>}
name="hinoko-harness-check-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

fail() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::error::$1"
  else
    echo "error: $1" >&2
  fi
  exit 1
}

docker run -d --init --name "$name" \
  -e HINOKO_GIT_TOKEN=secret-token -e HINOKO_GIT_HOST=git.example.com \
  "$image" >/dev/null
sleep 2
run_in() { docker exec "$@"; }

[ "$(run_in "$name" id -u)" = 60317 ] || fail "the harness does not run as uid 60317"
setuid=$(run_in "$name" find / -xdev -type f -perm /6000 2>/dev/null || true)
[ -z "$setuid" ] || fail "programs with a setuid or setgid bit: $(echo $setuid)"

for cli in claude codex opencode aider goose gh git node python3 'tmux -V'; do
  set -- $cli
  [ $# -gt 1 ] || set -- "$1" --version
  version=$(run_in "$name" "$@" 2>&1) || fail "$1 does not start"
  echo "$1: $(echo "$version" | head -n 1)"
done

# A session opened by a terminal, whose processes carry hinoko's marker
# (crates/agent/src/terminal.rs), runs on the entrypoint's server, without it.
run_in -e HINOKO_TERMINAL=check "$name" tmux new-session -d -s agent 'sleep 600'
marked=$(run_in "$name" sh -c 'grep -lsF HINOKO_TERMINAL=check /proc/[0-9]*/environ || true')
[ -z "$marked" ] || fail "processes of the tmux session carry the terminal's marker: $marked"
run_in "$name" tmux has-session -t agent || fail "the tmux session is gone"

credential() {
  printf 'protocol=https\nhost=%s\n\n' "$1" | run_in -i -e GIT_TERMINAL_PROMPT=0 "$name" git credential fill 2>/dev/null || true
}
credential git.example.com | grep -qx 'password=secret-token' || fail "no token for the workspace's host"
if credential other.example.com | grep -q secret-token; then
  fail "the token went to another host"
fi

echo "The harness image passes its checks."
