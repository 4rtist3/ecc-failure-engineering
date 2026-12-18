#!/usr/bin/env bash
# Restore an evidence backup into a destination directory (default: repo root).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TAR="${1:?usage: restore.sh <backup.tar.gz> [dest]}"
DEST="${2:-$ROOT}"
uv run python - "$TAR" "$DEST" <<'PY'
import sys
from pathlib import Path
from lab.ops.backup import restore
print(restore(Path(sys.argv[1]), Path(sys.argv[2])))
PY
echo "restored $TAR -> $DEST"
