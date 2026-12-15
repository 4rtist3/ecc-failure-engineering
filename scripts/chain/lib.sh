# Shared by scripts/chain/*.sh — sourced, not executed.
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
    h=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}') || { echo "cannot resolve docker bridge gateway" >&2; return 1; }
  fi
  echo "$h"
}
