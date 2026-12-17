#!/bin/sh
# The harness image's entrypoint: starts the tmux server that the
# workspace's terminals attach to, then waits for the container to stop.
#
# The server starts here, not from a terminal: hinoko ends every process of a
# terminal when it closes, so a session started by a terminal would end with
# it. A session started on this server lives as long as the container.
set -eu

# Codex keeps its settings and its ChatGPT sign-in in CODEX_HOME. Its update
# check stays off, and the sign-in saved in hinoko is written once, never over
# a newer one that Codex refreshed.
codex_home="${CODEX_HOME:-$HOME/.codex}"
mkdir -p "$codex_home"
if [ ! -e "$codex_home/config.toml" ]; then
	printf 'check_for_update_on_startup = false\n' >"$codex_home/config.toml"
fi
if [ -n "${CODEX_AUTH_JSON:-}" ] && [ ! -e "$codex_home/auth.json" ]; then
	(umask 077 && printf '%s\n' "$CODEX_AUTH_JSON" >"$codex_home/auth.json")
fi

tmux start-server \; set-option -g exit-empty off
exec sleep infinity
