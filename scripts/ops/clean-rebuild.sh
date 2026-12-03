#!/usr/bin/env bash
# Clean-rebuild drill: reproduce the project from a clean tree and prove the suite passes.
# Destructive to generated/ignored artifacts only (node_modules, runtime, .venv) — it does NOT
# touch tracked files. Review before running; intended for the handoff reproducibility check.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
echo "== removing generated artifacts (ignored only) =="
rm -rf node_modules runtime .venv
find . -name node_modules -maxdepth 3 -type d -prune -exec rm -rf {} + 2>/dev/null || true
echo "== reinstall =="
pnpm install --frozen-lockfile
uv sync
echo "== full test suite =="
make test
echo "clean-rebuild OK"
