#!/usr/bin/env bash
# Live smoke: fresh chain + api/relayer/indexer as separate processes + CLI submit -> confirmed.
# Uses schema "smoke" in the lab Postgres (make db-up). Keys are anvil's PUBLIC dev keys.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
export DATABASE_URL="postgres://ecclab:ecclab@127.0.0.1:55432/ecclab?options=-c%20search_path%3Dsmoke"
export SECRETS_DIR="$PWD/runtime/smoke-secrets"
export PORT=18080
LOGS=runtime/smoke-logs; mkdir -p "$LOGS" "$SECRETS_DIR"
PIDFILE="$ROOT/runtime/smoke.pids"
# `npx tsx` -> tsx -> node: stop the WHOLE tree, or a stale relayer keeps the DB advisory lock.
. "$ROOT/scripts/lib/process.sh"
. "$ROOT/scripts/lib/psql.sh"
PSQL="$(lab_psql)"
# Pre-flight (the hygiene scripts/e2e/dapp.sh already had): a run killed with SIGKILL leaves
# api/relayer/indexer holding $PORT and the database advisory lock, and every later run then dies at
# "api not ready" without saying why. Reap what THIS script recorded, then refuse to start while the port
# is held by anything else — an unknown process is never killed.
stop_recorded_services "$PIDFILE"
require_port_free "$PORT"
"$PSQL" "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "DROP SCHEMA IF EXISTS smoke CASCADE; CREATE SCHEMA smoke;"
printf '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' > "$SECRETS_DIR/relayer.key"; chmod 600 "$SECRETS_DIR/relayer.key"
bash scripts/chain/reset.sh >/dev/null
pids=()
start_service() {   # <api|relayer|indexer> — records the pid so the next run can clean up after a SIGKILL
  npx tsx "src/main/$1.ts" > "../../$LOGS/$1.log" 2>&1 &
  local pid=$!
  pids+=("$pid")
  printf '%s\n' "$pid" >> "$PIDFILE"
}
cleanup() { for p in "${pids[@]}"; do stop_tree "$p"; done; rm -f "$PIDFILE"; bash "$ROOT/scripts/chain/down.sh"; }
trap cleanup EXIT
cd services/backend
start_service api
for _ in $(seq 1 100); do curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null && break; sleep 0.2; done
curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null || { echo "SMOKE FAIL: api not ready"; cat "../../$LOGS/api.log"; exit 1; }
start_service relayer
start_service indexer
OUT=$(npx tsx src/cli/main.ts submit --api "http://127.0.0.1:$PORT" --from LBA --amount 2)
HASH=$(echo "$OUT" | python3 -c "import json,sys;print(json.load(sys.stdin)['orderHash'])")
for _ in $(seq 1 75); do
  ST=$(curl -s "http://127.0.0.1:$PORT/orders/$HASH")
  echo "$ST" | grep -q '"status":"confirmed"' && echo "$ST" | grep -q '"amountOut":"[0-9]' && { echo "SMOKE OK $ST"; exit 0; }
  sleep 0.2
done
echo "SMOKE FAIL: last status $ST"; tail -5 "../../$LOGS"/*.log; exit 1
