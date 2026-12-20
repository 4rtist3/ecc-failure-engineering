#!/usr/bin/env bash
# Runs inside ecclab/backend:test (started by scripts/e2e/stack.sh). The worktree is bind-mounted read-only at
# /src; node_modules are baked in /app, so the source is synced (never baked) exactly like deploy/docker/ts-tests.sh.
# Then the DApp client flow (tests/e2e/dapp-swap.ts) is driven against the RUNNING compose stack.
# BACKEND_URL / RPC_URL / NODE_EXTRA_CA_CERTS are set by the host script.
set -euo pipefail
tar -C /src --exclude=node_modules --exclude=.git --exclude=.venv --exclude=runs --exclude=runtime \
    --exclude=contracts/lib --exclude=contracts/out --exclude=contracts/cache --exclude=contracts/broadcast \
    --exclude=deploy/certs --exclude=.superpowers -cf - . | tar -C /app -xf -
cd /app/services/backend
# Same invocation as scripts/e2e/dapp.sh (host e2e): the entry file lives outside the workspace, so `viem` and
# `tsx` are resolved from the backend workspace the script runs in.
exec npx tsx ../../tests/e2e/dapp-swap.ts
