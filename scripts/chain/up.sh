#!/usr/bin/env bash
# Start anvil (chainId 31337) on loopback in the background; pid in runtime/anvil.pid.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p runtime
if [ -f runtime/anvil.pid ] && kill -0 "$(cat runtime/anvil.pid)" 2>/dev/null; then
  echo "anvil already running (pid $(cat runtime/anvil.pid))"; exit 0
fi
# A new anvil is an empty chain: any previous deployment manifest no longer describes it.
rm -f deployments/31337.json
anvil --chain-id 31337 --host 127.0.0.1 --port 8545 --silent > runtime/anvil.log 2>&1 &
echo $! > runtime/anvil.pid
for _ in $(seq 1 50); do
  cast chain-id --rpc-url http://127.0.0.1:8545 >/dev/null 2>&1 && { echo "anvil up (pid $(cat runtime/anvil.pid))"; exit 0; }
  sleep 0.1
done
echo "anvil did not start; see runtime/anvil.log" >&2; exit 1
