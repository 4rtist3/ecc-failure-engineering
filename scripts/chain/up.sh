#!/usr/bin/env bash
# Start anvil (chainId 31337) in the background; pid in runtime/anvil.pid, RPC URL in runtime/anvil.rpc,
# the argv it was launched with in runtime/anvil.argv (down.sh/up.sh match it to tell OUR anvil from another
# checkout's).
# Binds 127.0.0.1 by default. ANVIL_HOST=bridge binds the docker bridge gateway only, so the
# compose backend can reach it without exposing the RPC on every interface (Proposal 7.8).
set -euo pipefail
cd "$(dirname "$0")/../.."
. scripts/chain/lib.sh
mkdir -p runtime
if [ -f runtime/anvil.pid ]; then
  pid="$(cat runtime/anvil.pid)"
  # Trust the pid file only when that pid really IS the anvil this repo started (same check down.sh uses):
  # a stale pid may have been reused by an unrelated process, and "anvil already running" would then hide a
  # dead chain behind a live pid.
  if anvil_is_ours "$pid"; then echo "anvil already running (pid $pid)"; exit 0; fi
  rm -f runtime/anvil.pid runtime/anvil.argv   # stale: that pid is gone, or belongs to something else
fi
# A new anvil is an empty chain: any previous deployment manifest no longer describes it.
rm -f deployments/31337.json runtime/anvil.rpc
if ! command -v anvil >/dev/null 2>&1; then
  echo "anvil not found on PATH: install foundry (curl -L https://foundry.paradigm.xyz | bash && foundryup)" >&2
  exit 1
fi
BIND=$(anvil_bind)
echo "http://$BIND:8545" > runtime/anvil.rpc
ARGS=(--chain-id 31337 --host "$BIND" --port 8545 --silent)
printf '%s\n' "${ARGS[*]}" > runtime/anvil.argv
anvil "${ARGS[@]}" > runtime/anvil.log 2>&1 &
pid=$!
echo "$pid" > runtime/anvil.pid
for _ in $(seq 1 50); do
  cast chain-id --rpc-url "$(lab_rpc)" >/dev/null 2>&1 && { echo "anvil up (pid $pid, rpc $(lab_rpc))"; exit 0; }
  kill -0 "$pid" 2>/dev/null || break # it died: do not wait out the timeout
  sleep 0.1
done
# Failed start: leave no pid file (a stale pid can later belong to an unrelated process), no argv record and
# no RPC URL.
kill "$pid" 2>/dev/null || true
rm -f runtime/anvil.pid runtime/anvil.rpc runtime/anvil.argv
echo "anvil did not start; see runtime/anvil.log" >&2; exit 1
