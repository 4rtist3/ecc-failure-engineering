#!/usr/bin/env bash
# Stop the lab anvil if this repo started it (pid file). Chain state is in-memory: a stop is a wipe.
set -euo pipefail
cd "$(dirname "$0")/../.."
. scripts/chain/lib.sh
if [ -f runtime/anvil.pid ]; then
  pid=$(cat runtime/anvil.pid)
  # Signal it only if it really is the anvil THIS repo started (anvil_is_ours): a stale pid may have been
  # reused by another process, and an anvil of another checkout — or a wrapper whose name merely contains
  # "anvil" — is not ours to stop.
  if anvil_is_ours "$pid"; then
    kill "$pid" 2>/dev/null || true
    # wait up to ~5 s; a zombie (state Z) counts as gone, its parent just has not reaped it yet
    for _ in $(seq 1 50); do
      state=$(ps -p "$pid" -o stat= 2>/dev/null) || break
      case "$state" in Z*) break ;; esac
      sleep 0.1
    done
  fi
  rm -f runtime/anvil.pid
fi
rm -f runtime/anvil.rpc runtime/anvil.argv
