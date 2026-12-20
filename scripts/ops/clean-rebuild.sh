#!/usr/bin/env bash
# Clean-rebuild drill: reproduce the project from a clean tree and prove the suite passes.
# Destructive to generated/ignored artifacts only (node_modules, runtime, .venv) — it does NOT
# touch tracked files, and it refuses while runtime/backup still holds exported lab evidence.
# Review before running; intended for the handoff reproducibility check.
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
# runtime/backup is NOT cache: it holds exported lab evidence (the runs/ tarball and the pg_dump of the
# profile that was running, written by scripts/ops/backup.sh and by a lab-switch export). The stack guard
# above does not cover a stack that is already down, so refuse here and name what would be deleted.
if [ -d runtime/backup ] && [ -n "$(ls -A runtime/backup 2>/dev/null)" ]; then
  echo "ERROR: refusing to clean-rebuild: runtime/backup still holds exported lab evidence:" >&2
  ls -A runtime/backup | sed 's/^/  /' >&2
  echo "move it out of the tree (e.g. mv runtime/backup ~/ecclab-backup) and re-run" >&2
  exit 1
fi
echo "== removing generated artifacts (ignored only) =="
rm -rf node_modules runtime .venv
# -maxdepth is a GLOBAL option: GNU find warns and ignores it when it is written after a positional
# argument, and the 2>/dev/null || true below would swallow exactly that warning.
find . -maxdepth 3 -name node_modules -type d -prune -exec rm -rf {} + 2>/dev/null || true
echo "== reinstall =="
pnpm install --frozen-lockfile
uv sync
echo "== full test suite =="
make test
echo "clean-rebuild OK"
