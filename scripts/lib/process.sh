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
