#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -f runtime/anvil.pid ]; then
  kill "$(cat runtime/anvil.pid)" 2>/dev/null || true
  rm -f runtime/anvil.pid
fi
