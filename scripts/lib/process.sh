# Shared process helpers — sourced, not executed. Portable: Linux and macOS (pgrep -P, kill).
#
# `npx tsx x.ts &` gives you the PID of npx. The program you care about is a GRANDCHILD
# (npx -> tsx -> node). Killing the parent leaves the real process running: a stale api keeps the
# port, a stale relayer keeps the database-wide advisory lock and breaks later tests.
# kill_tree stops the leaves first so no process is left behind (and none restarts a child).

kill_tree() {
  local pid=$1 child
  for child in $(pgrep -P "$pid" 2>/dev/null); do kill_tree "$child"; done
  kill "$pid" 2>/dev/null || true
}

# kill_tree, then wait (bounded) until the process is really gone.
# A zombie (state Z) counts as gone: it cannot hold a port or a lock, its parent just has not reaped it.
stop_tree() {
  local pid=$1 i state
  kill_tree "$pid"
  for i in $(seq 1 50); do
    state=$(ps -p "$pid" -o stat= 2>/dev/null) || return 0
    case "$state" in Z*) return 0 ;; esac
    sleep 0.1
  done
  kill -9 "$pid" 2>/dev/null || true
}

# ---- pidfile + port hygiene (host smoke / e2e runs) -----------------------------
# A service is stopped only when the script that wants it stopped recorded its pid AND that pid still runs
# one of the three backend entry points: a pid recycled by another process is never signalled, and nothing
# is ever matched by pattern ("whatever holds the port").
BACKEND_SERVICE_RE='src/main/(api|relayer|indexer)\.ts'

is_our_service() {
  local pid="$1" args
  [ -n "$pid" ] || return 1
  args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  [ -n "$args" ] || return 1
  grep -Eq "$BACKEND_SERVICE_RE" <<<"$args"
}

# Stop what an earlier run of THIS script left behind (pids in $1), then forget the file.
# Without this a SIGKILLed run leaves api/relayer/indexer holding the port and the DB advisory lock, and
# every later run dies at "api not ready" without ever saying why.
stop_recorded_services() {
  local pidfile="$1" p
  [ -f "$pidfile" ] || return 0
  for p in $(cat "$pidfile"); do
    if is_our_service "$p"; then stop_tree "$p"; fi
  done
  rm -f "$pidfile"
}

port_pids() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true
  elif command -v ss >/dev/null 2>&1; then
    ss -ltnpH "sport = :$port" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 || true
  else
    echo "WARN: no lsof/ss — cannot check port $port before starting" >&2
  fi
}

# A port held by something this script did not start: stop and say so. Never kill an unknown process.
require_port_free() {
  local port="$1" p
  for p in $(port_pids "$port"); do
    echo "SMOKE FAIL: port $port is held by a process this script did not start:" >&2
    echo "  pid $p: $(ps -p "$p" -o args= 2>/dev/null || echo '?')" >&2
    echo "  Refusing to kill an unknown process — stop it by hand (or set PORT) and re-run." >&2
    exit 1
  done
}
