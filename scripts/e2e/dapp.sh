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
PIDFILE=runtime/dappe2e.pids
# Shared resolver (scripts/lib/psql.sh): psql on PATH, else a Homebrew libpq, else one clear message.
. "$ROOT/scripts/lib/psql.sh"
PSQL="$(lab_psql)"

# ---- process hygiene (review L12–L22) ------------------------------------------------
# Không bao giờ kill "thứ gì đang chiếm cổng" hay "thứ gì khớp một pattern": chỉ dừng tiến trình CHÍNH script
# này đã khởi động (pid do nó ghi vào $PIDFILE) VÀ cmdline của pid đó vẫn là một trong ba service của mình.
# Tiến trình lạ đang chiếm cổng -> báo lỗi rõ ràng, không đụng vào. Dừng bằng SIGTERM trước, chờ, chỉ SIGKILL
# khi không chịu dừng.
# `npx tsx src/main/x.ts` hiện trong `ps` là "npm exec tsx src/main/x.ts" (wrapper) và
# "…/tsx/dist/cli.mjs src/main/x.ts" (service): khớp theo đường dẫn script, không theo chữ "tsx ".
SERVICE_RE='src/main/(api|relayer|indexer)\.ts'
pids=()

# pid + mọi hậu duệ (npx -> tsx -> node), lá trước gốc.
tree_pids() {
  local pid=$1 child
  for child in $(pgrep -P "$pid" 2>/dev/null); do tree_pids "$child"; done
  printf '%s\n' "$pid"
}

# pid còn sống VÀ đúng là service của script này? (pid chết, hoặc pid đã bị tiến trình khác tái sử dụng -> sai)
is_our_service() {
  local pid="$1" args
  [ -n "$pid" ] || return 1
  args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  [ -n "$args" ] || return 1
  grep -Eq "$SERVICE_RE" <<<"$args"
}

# SIGTERM cả cây, chờ tối đa ~5 s cho CẢ cây biến mất (zombie coi như đã dừng), rồi mới SIGKILL cả cây.
stop_our_tree() {
  local root="$1" member state alive
  is_our_service "$root" || return 0
  local tree; tree="$(tree_pids "$root")"
  for member in $tree; do kill -TERM "$member" 2>/dev/null || true; done
  for _ in $(seq 1 50); do
    alive=0
    for member in $tree; do
      state="$(ps -p "$member" -o stat= 2>/dev/null || true)"
      case "$state" in ""|Z*) continue ;; esac   # đã dừng / zombie: không còn giữ cổng hay khoá
      alive=1; break
    done
    [ "$alive" = 0 ] && return 0
    sleep 0.1
  done
  for member in $tree; do kill -KILL "$member" 2>/dev/null || true; done
}

# Chỉ dừng những gì lần chạy trước CỦA SCRIPT NÀY để lại (pidfile), không quét theo pattern.
stop_our_services() {
  local p
  if [ -f "$PIDFILE" ]; then
    for p in $(cat "$PIDFILE"); do stop_our_tree "$p"; done
  fi
  rm -f "$PIDFILE"
  pids=()
}

port_pids() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -tiTCP:"$PORT" -sTCP:LISTEN 2>/dev/null || true
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnpH "sport = :$PORT" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 || true
  else
    echo "WARN: không có lsof/ss — không kiểm được cổng $PORT trước khi chạy" >&2
  fi
}

# Cổng bị chiếm bởi thứ không phải của mình -> dừng hẳn, KHÔNG kill.
require_port_free() {
  local p
  for p in $(port_pids); do
    echo "E2E FAIL: cổng $PORT đang bị chiếm bởi tiến trình KHÔNG phải do script này khởi động:" >&2
    echo "  pid $p: $(ps -p "$p" -o args= 2>/dev/null || echo '?')" >&2
    echo "  Script không kill tiến trình lạ. Dừng nó bằng tay (hoặc đổi PORT) rồi chạy lại." >&2
    exit 1
  done
}

start_service() {   # <api|relayer|indexer>
  ( cd services/backend && exec npx tsx "src/main/$1.ts" ) > "$LOGS/$1.log" 2>&1 &
  local pid=$!
  pids+=("$pid")
  printf '%s\n' "$pid" >> "$PIDFILE"
}

cleanup() {
  stop_our_services
  bash "$ROOT/scripts/chain/down.sh" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Pre-flight: dọn đúng những gì lần chạy trước của script này để lại, rồi đòi cổng trống.
stop_our_services
require_port_free

"$PSQL" "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab" -qc "DROP SCHEMA IF EXISTS dappe2e CASCADE; CREATE SCHEMA dappe2e;"
printf '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a' > "$SECRETS_DIR/relayer.key"; chmod 600 "$SECRETS_DIR/relayer.key"
bash scripts/chain/reset.sh >/dev/null

start_service api
for _ in $(seq 1 100); do curl -sf "$BACKEND_URL/health/ready" >/dev/null && break; sleep 0.2; done
curl -sf "$BACKEND_URL/health/ready" >/dev/null || { echo "E2E FAIL: api not ready"; cat "$LOGS/api.log"; exit 1; }
start_service relayer
start_service indexer
( cd services/backend && npx tsx ../../tests/e2e/dapp-swap.ts ) || { echo "E2E FAIL"; tail -n 8 "$LOGS"/*.log; exit 1; }
