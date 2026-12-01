#!/usr/bin/env bash
# Kiểm toolchain. Không in biến môi trường hoặc secret.
set -u
fail=0
check() { # name, command printing version
  local name=$1; shift
  local out
  if out=$("$@" 2>/dev/null | head -1) && [ -n "$out" ]; then
    printf 'ok   %-8s %s\n' "$name" "$out"
  else
    printf 'MISS %-8s\n' "$name"; fail=1
  fi
}
check node node --version
node_major=$(node --version 2>/dev/null | sed -E 's/^v([0-9]+).*/\1/')
if [ -n "${node_major:-}" ] && [ "$node_major" -lt 22 ]; then echo "FAIL node >= 22 required"; fail=1; fi
check pnpm pnpm --version
check uv uv --version
check python uv run --no-sync python -c 'import sys; assert sys.version_info[:2] >= (3, 12); print(sys.version.split()[0])'
check forge forge --version
check anvil anvil --version
check docker docker --version
PSQL=$(command -v psql || ls "$(brew --prefix libpq 2>/dev/null)/bin/psql" 2>/dev/null)
check psql "${PSQL:-psql}" --version
exit $fail
