#!/usr/bin/env bash
# Fails when a migration of the base branch was changed, renamed or removed,
# or when a migration holds a carriage return (CRLF line endings). sqlx
# checksums each file byte for byte: a hub whose database applied the old
# file refuses to start.
#
#   .github/scripts/check-migrations.sh [base]   # base: origin/dev by default
#
# The changes are those of HEAD since it left `base` (git diff base...HEAD),
# so a migration added to `base` meanwhile is not taken for a removal.
set -euo pipefail

base=${1:-origin/dev}
dir=crates/hub/migrations
status=0

if ! git merge-base "$base" HEAD >/dev/null; then
  echo "No common history with $base: fetch it, and the full history of HEAD (fetch-depth: 0)." >&2
  exit 2
fi

error() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    echo "::error file=$1::$2"
  else
    echo "$1: $2" >&2
  fi
  status=1
}

while IFS=$'\t' read -r change path; do
  case "$change" in
    D) error "$path" "This migration is on $base and was removed. Restore it." ;;
    *) error "$path" "This migration is on $base and was changed. Restore it and add a new migration." ;;
  esac
done < <(git diff --no-renames --name-status --diff-filter=DMT "$base...HEAD" -- "$dir")

# The committed bytes, whatever the checkout converted.
while read -r path; do
  if git cat-file blob "HEAD:$path" | grep -qU $'\r'; then
    error "$path" "This migration has CRLF line endings. Convert it to LF."
  fi
done < <(git ls-tree -r --name-only HEAD -- "$dir")

if [ "$status" -eq 0 ]; then
  echo "Migrations: none of $base changed, all LF."
fi
exit "$status"
