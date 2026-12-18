#!/usr/bin/env bash
# Backup lab evidence (runs/ + data/public-corpus/) and, if the compose DB is up, a pg_dump.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/runtime/backup/evidence-$(date -u +%Y%m%dT%H%M%SZ).tar.gz}"
mkdir -p "$(dirname "$OUT")"
uv run python -m lab.ops.backup "$OUT"
# Optional DB dump (only if the lab postgres is running on 55432)
if pg_isready -h 127.0.0.1 -p 55432 >/dev/null 2>&1; then
  SQL="${OUT%.tar.gz}.sql"
  if ! PGPASSWORD=ecclab pg_dump -h 127.0.0.1 -p 55432 -U ecclab ecclab > "$SQL"; then
    rm -f "$SQL"
    echo "ERROR: pg_dump failed; evidence tarball kept at $OUT" >&2
    exit 1
  fi
fi
echo "backup -> $OUT"
