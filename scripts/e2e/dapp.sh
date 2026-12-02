#!/usr/bin/env bash
# U07 DApp E2E: fresh chain + api/relayer/indexer, then the DApp client flow (tests/e2e/dapp-swap.ts).
# Requires the lab Postgres (make db-up). Uses anvil's PUBLIC dev keys.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
export DATABASE_URL="postgres://ecclab:ecclab@127.0.0.1:55432/ecclab?options=-c%20search_path%3Ddappe2e"
export SECRETS_DIR="$PWD/runtime/dappe2e-secrets"
export PORT=18080
export BACKEND_URL="http://127.0.0.1:$PORT"
LOGS=runtime/dappe2e-logs; mkdir -p "$LOGS" "$SECRETS_DIR"
PSQL=psql; command -v psql >/dev/null || PSQL="$(brew --prefix libpq)/bin/psql"
"$PSQL" "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "DROP SCHEMA IF EXISTS dappe2e CASCADE; CREATE SCHEMA dappe2e;"
printf '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' > "$SECRETS_DIR/relayer.key"; chmod 600 "$SECRETS_DIR/relayer.key"
bash scripts/chain/reset.sh >/dev/null
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; bash "$ROOT/scripts/chain/down.sh"; }
trap cleanup EXIT
( cd services/backend && npx tsx src/main/api.ts > "$ROOT/$LOGS/api.log" 2>&1 & echo $! > "$ROOT/$LOGS/api.pid" )
pids+=($(cat "$LOGS/api.pid"))
for _ in $(seq 1 100); do curl -sf "$BACKEND_URL/health/ready" >/dev/null && break; sleep 0.2; done
curl -sf "$BACKEND_URL/health/ready" >/dev/null || { echo "E2E FAIL: api not ready"; cat "$LOGS/api.log"; exit 1; }
( cd services/backend && npx tsx src/main/relayer.ts > "$ROOT/$LOGS/relayer.log" 2>&1 & echo $! > "$ROOT/$LOGS/relayer.pid" )
pids+=($(cat "$LOGS/relayer.pid"))
( cd services/backend && npx tsx src/main/indexer.ts > "$ROOT/$LOGS/indexer.log" 2>&1 & echo $! > "$ROOT/$LOGS/indexer.pid" )
pids+=($(cat "$LOGS/indexer.pid"))
npx tsx tests/e2e/dapp-swap.ts || { echo "E2E FAIL"; tail -8 "$LOGS"/*.log; exit 1; }
