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
# The CLI is not enough: compose needs the daemon socket. Without group `docker` the Makefile falls back to
# `sudo docker`, which resets the environment (handled: env file + SUDO_UID) but is not the intended setup.
if docker info >/dev/null 2>&1; then
  printf 'ok   %-8s %s\n' socket "daemon reachable by $(id -un) (group docker)"
elif sudo -n docker info >/dev/null 2>&1; then
  printf 'WARN %-8s %s\n' socket "daemon only via 'sudo docker' (Makefile handles it; prefer: sudo usermod -aG docker \$USER, then log in again)"
else
  printf 'FAIL %-8s %s\n' socket "docker daemon not reachable (is it running? group docker / sudo rights?)"; fail=1
fi
# Shared resolver (scripts/lib/psql.sh); its "not found" message is suppressed because `check` reports MISS.
. "$(dirname "$0")/../lib/psql.sh"
PSQL="$(lab_psql 2>/dev/null)" || PSQL=""
check psql "${PSQL:-psql}" --version
exit $fail
