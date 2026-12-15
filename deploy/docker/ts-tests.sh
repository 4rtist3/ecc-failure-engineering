#!/usr/bin/env bash
# Runs inside ecclab/backend:test. The worktree is bind-mounted read-only at /src; node_modules are baked in /app.
# Source is synced (not baked) so a code edit never needs an image rebuild.
set -euo pipefail
tar -C /src --exclude=node_modules --exclude=.git --exclude=.venv --exclude=runs --exclude=runtime \
    --exclude=contracts/lib --exclude=contracts/out --exclude=contracts/cache --exclude=deploy/certs \
    --exclude=.superpowers -cf - . | tar -C /app -xf -
cd /app
echo "== packages (crypto-vectors, schemas) =="
pnpm --filter './packages/*' --if-present test
echo "== DApp vitest =="
pnpm --filter @ecclab/dapp test
echo "== DApp typecheck =="
pnpm --filter @ecclab/dapp typecheck
echo "== backend vitest (test/unit only; live-chain/DB suites are out of scope here) =="
cd services/backend
pnpm exec vitest run --config vitest.nolive.config.ts
