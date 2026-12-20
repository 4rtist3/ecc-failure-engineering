#!/usr/bin/env bash
# Backup lab evidence (runs/ + data/public-corpus/) and, if the compose DB is up, a pg_dump.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/runtime/backup/evidence-$(date -u +%Y%m%dT%H%M%SZ).tar.gz}"
mkdir -p "$(dirname "$OUT")"
uv run python -m lab.ops.backup "$OUT"
# Optional DB dump. The probe and the dump MUST look at the same server, so one set of values feeds both — a
# hardcoded probe next to a parameterised dump drifts silently — and a probe that fails NAMES itself instead of
# dropping the dump without a word.
DB_HOST="${DB_HOST:-127.0.0.1}" DB_PORT="${DB_PORT:-55432}" DB_USER="${DB_USER:-ecclab}" DB_NAME="${DB_NAME:-ecclab}"
# One argv ARRAY feeds both the probe and the message that names it: the arguments are quoted once, by the
# array, so a value carrying a space stays one argument instead of being re-split by an unquoted expansion.
PROBE=(pg_isready -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME")
SQL="${OUT%.tar.gz}.sql"
if "${PROBE[@]}" >/dev/null 2>&1; then
  if ! PGPASSWORD="${PGPASSWORD:-ecclab}" pg_dump -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" "$DB_NAME" > "$SQL"; then
    rm -f "$SQL"
    echo "ERROR: pg_dump failed; evidence tarball kept at $OUT" >&2
    exit 1
  fi
  echo "db dump -> $SQL"
else
  echo "WARNING: no DB dump — probe failed: ${PROBE[*]}" >&2
fi
echo "backup -> $OUT"
