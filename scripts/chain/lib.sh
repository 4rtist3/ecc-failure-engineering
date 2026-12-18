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
