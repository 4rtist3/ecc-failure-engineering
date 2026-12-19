#!/usr/bin/env bash
# Clean-rebuild drill: reproduce the project from a clean tree and prove the suite passes.
# Destructive to generated/ignored artifacts only (node_modules, runtime, .venv) — it does NOT
# touch tracked files. Review before running; intended for the handoff reproducibility check.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
# runtime/ is not just a cache: a RUNNING stack reads runtime/secrets/<profile> (api/relayer keys),
# runtime/compose.env and runtime/image-pins.env, and lab-runner writes runtime/truth. Deleting it under a live
# stack breaks that stack mid-flight, so refuse while any ecclab-* compose project still has containers up.
DOCKER="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
STACKS="$($DOCKER ps --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | grep '^ecclab-' | sort -u || true)"
if [ -n "$STACKS" ]; then
  echo "ERROR: refusing to clean-rebuild while a stack is running (runtime/ is in use):" >&2
  echo "$STACKS" | sed 's/^/  /' >&2
  echo "stop it first: make lab-down PROFILE=<profile>   (or make reset-demo PROFILE=<profile>)" >&2
  exit 1
fi
echo "== removing generated artifacts (ignored only) =="
rm -rf node_modules runtime .venv
find . -name node_modules -maxdepth 3 -type d -prune -exec rm -rf {} + 2>/dev/null || true
echo "== reinstall =="
pnpm install --frozen-lockfile
uv sync
echo "== full test suite =="
make test
echo "clean-rebuild OK"
