#!/usr/bin/env bash
# Starts a workflow_dispatch workflow on another repository's `dev` branch and waits for its result.
#
#   GH_TOKEN=... dispatch.sh <owner/repo> <workflow file> [input=value ...]
set -euo pipefail

repo="$1" workflow="$2"
shift 2
inputs=()
for input in "$@"; do inputs+=(-f "$input"); done
interval="${POLL_SECONDS:-10}"

# GitHub does not say which run a dispatch started: it is the first one newer than the last before it.
latest() {
  gh run list --repo "$repo" --workflow "$workflow" --branch dev --event workflow_dispatch \
    --limit 1 --json databaseId --jq '.[0].databaseId // 0'
}

before="$(latest)"
gh workflow run "$workflow" --repo "$repo" --ref dev "${inputs[@]}"
run="$before"
for _ in $(seq 30); do
  sleep "$interval"
  run="$(latest)"
  [ "$run" -gt "$before" ] && break
done
if [ "$run" -le "$before" ]; then
  echo "::error::$repo: $workflow did not start"
  exit 1
fi
echo "https://github.com/$repo/actions/runs/$run"

# `gh run watch` needs a permission that fine-grained tokens cannot have. The job's timeout ends this.
while :; do
  # One failed read is not a failed deploy.
  state="$(gh run view "$run" --repo "$repo" --json status,conclusion --jq '.status + " " + .conclusion' || true)"
  case "$state" in
    "completed success") echo "$repo: deployed"; exit 0 ;;
    completed*) echo "::error::$repo: $workflow ended with ${state#completed }"; exit 1 ;;
  esac
  sleep "$interval"
done
