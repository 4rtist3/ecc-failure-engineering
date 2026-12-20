# Shared by scripts/chain/*.sh — sourced, not executed.
# shellcheck shell=bash
# RPC_URL env wins; else the URL recorded by up.sh in runtime/anvil.rpc; else loopback.
lab_rpc() {
  if [ -n "${RPC_URL:-}" ]; then echo "$RPC_URL"; return; fi
  if [ -s runtime/anvil.rpc ]; then cat runtime/anvil.rpc; return; fi
  echo "http://127.0.0.1:8545"
}
# ANVIL_HOST=bridge binds anvil to the docker bridge gateway only (for the compose backend,
# 7.8: RPC stays off public interfaces). Default is loopback.
anvil_bind() {
  local h="${ANVIL_HOST:-127.0.0.1}"
  if [ "$h" = "bridge" ]; then
    # $DOCKER like the Makefile: plain `docker` when the daemon is reachable, `sudo docker` otherwise
    # (sudo resets the environment, so DOCKER must be resolved here, not inherited). Unquoted on purpose: it
    # may be two words.
    local docker_bin="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
    # shellcheck disable=SC2086
    h=$($docker_bin network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}') || { echo "cannot resolve docker bridge gateway" >&2; return 1; }
  fi
  echo "$h"
}

# Is pid $1 the anvil THIS repo started? Two layers, the second only when up.sh recorded something:
#   1. comm must be exactly "anvil" (basename: macOS `ps -o comm=` prints a full path) — a wrapper or another
#      binary whose name merely CONTAINS "anvil" is not ours, so a `*anvil*` glob is too loose;
#   2. when up.sh recorded the argv it launched (runtime/anvil.argv), the live command line must still
#      contain it — an anvil of ANOTHER checkout (other --host/--port) is not ours to signal.
# Without a record (a pid file written by hand, or by an older up.sh) only layer 1 applies.
anvil_is_ours() {
  local pid="$1" comm args want
  [ -n "$pid" ] || return 1
  comm="$(ps -p "$pid" -o comm= 2>/dev/null || true)"
  comm="${comm##*/}"
  comm="$(printf '%s' "$comm" | tr -d '[:space:]')"
  [ "$comm" = "anvil" ] || return 1
  [ -f runtime/anvil.argv ] || return 0
  want="$(cat runtime/anvil.argv 2>/dev/null || true)"
  [ -n "$want" ] || return 0
  args="$(ps -p "$pid" -o args= 2>/dev/null || true)"
  case "$args" in *"$want"*) return 0 ;; esac
  return 1
}
