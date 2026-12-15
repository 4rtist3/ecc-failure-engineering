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
psql "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "DROP SCHEMA IF EXISTS smoke CASCADE; CREATE SCHEMA smoke;" 2>/dev/null \
  || "$(brew --prefix libpq)/bin/psql" "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "DROP SCHEMA IF EXISTS smoke CASCADE; CREATE SCHEMA smoke;"
printf '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' > "$SECRETS_DIR/relayer.key"; chmod 600 "$SECRETS_DIR/relayer.key"
bash scripts/chain/reset.sh >/dev/null
pids=()
# `npx tsx` -> tsx -> node: stop the WHOLE tree, or a stale relayer keeps the DB advisory lock.
. "$ROOT/scripts/lib/process.sh"
cleanup() { for p in "${pids[@]}"; do stop_tree "$p"; done; bash "$ROOT/scripts/chain/down.sh"; }
trap cleanup EXIT
cd services/backend
npx tsx src/main/api.ts > "../../$LOGS/api.log" 2>&1 & pids+=($!)
for _ in $(seq 1 100); do curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null && break; sleep 0.2; done
curl -sf "http://127.0.0.1:$PORT/health/ready" >/dev/null || { echo "SMOKE FAIL: api not ready"; cat "../../$LOGS/api.log"; exit 1; }
npx tsx src/main/relayer.ts > "../../$LOGS/relayer.log" 2>&1 & pids+=($!)
npx tsx src/main/indexer.ts > "../../$LOGS/indexer.log" 2>&1 & pids+=($!)
OUT=$(npx tsx src/cli/main.ts submit --api "http://127.0.0.1:$PORT" --from LBA --amount 2)
HASH=$(echo "$OUT" | python3 -c "import json,sys;print(json.load(sys.stdin)['orderHash'])")
for _ in $(seq 1 75); do
  ST=$(curl -s "http://127.0.0.1:$PORT/orders/$HASH")
  echo "$ST" | grep -q '"status":"confirmed"' && echo "$ST" | grep -q '"amountOut":"[0-9]' && { echo "SMOKE OK $ST"; exit 0; }
  sleep 0.2
done
echo "SMOKE FAIL: last status $ST"; tail -5 "../../$LOGS"/*.log; exit 1
