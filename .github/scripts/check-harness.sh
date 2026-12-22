#!/usr/bin/env bash
# Checks an image of the harness of AI workspaces (Dockerfile, `harness`):
# it runs as its own user with no setuid program, every CLI starts, Aider
# edits a file with a model's answer, a tmux session outlives the terminal
# that opened it, and the git token goes to the workspace's host alone.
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

# Aider runs with newer dependencies than it asks for (harness/overrides.txt),
# and some only fail once a model answers: `aider --version` still works then.
# A fake OpenAI server in the container answers with an edit, streamed or not.
aider_edits() {
  run_in -i "$name" python3 - "$1" <<'PY'
import json, os, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

EDIT = "calc.py\n```python\n<<<<<<< SEARCH\n    return a - b\n=======\n    return a + b\n>>>>>>> REPLACE\n```\n"


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        stream = bool(asked.get("stream"))
        message = {"role": "assistant", "content": EDIT}
        answer = {"id": "1", "created": 1, "model": asked["model"]}
        answer["object"] = "chat.completion.chunk" if stream else "chat.completion"
        choice = {"index": 0, "finish_reason": "stop", "delta" if stream else "message": message}
        body = json.dumps({**answer, "choices": [choice]})
        if stream:
            body = f"data: {body}\n\ndata: [DONE]\n\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if stream else "application/json")
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())


server = HTTPServer(("127.0.0.1", 0), Model)
threading.Thread(target=server.serve_forever, daemon=True).start()
os.chdir(tempfile.mkdtemp())
with open("calc.py", "w") as file:
    file.write("def add(a, b):\n    return a - b\n")
git = ["git", "-c", "user.name=check", "-c", "user.email=check@example.com"]
subprocess.run([*git, "init", "-q"], check=True)
subprocess.run([*git, "add", "calc.py"], check=True)
subprocess.run([*git, "commit", "-qm", "init"], check=True)
result = subprocess.run(
    ["aider", sys.argv[1], "--model", "openai/gpt-4o", "--edit-format", "diff", "--yes-always",
     "--no-gitignore", "--no-auto-commits", "--no-show-model-warnings", "--analytics-disable",
     "--message", "fix add", "calc.py"],
    env={**os.environ, "OPENAI_API_KEY": "check",
         "OPENAI_API_BASE": f"http://127.0.0.1:{server.server_port}/v1"},
    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300,
)
with open("calc.py") as file:
    if "return a + b" not in file.read():
        sys.exit(result.stdout[-3000:])
PY
}
for mode in --stream --no-stream; do
  aider_edits "$mode" || fail "aider does not apply a model's answer ($mode)"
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
