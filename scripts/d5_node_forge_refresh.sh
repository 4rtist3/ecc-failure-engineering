#!/usr/bin/env bash
# Re-run the D5 fixtures through node-forge@1.3.3 and commit the verdict log
# lab/track_g/adapters/node_forge/verdicts.json. Requires npm network access the first time;
# tests replay the committed log and never need node-forge installed.
set -euo pipefail
cd "$(dirname "$0")/.."
T="$(mktemp -d "${TMPDIR:-/tmp}/nf-refresh.XXXX")"; trap 'rm -rf "$T"' EXIT
( cd "$T" && npm init -y >/dev/null 2>&1 && npm install --no-audit --no-fund node-forge@1.3.3 >/dev/null 2>&1 )
PY="${PYTHON:-python}"
# The temp dir travels as an ARGUMENT (sys.argv), never interpolated into the Python source: a path with a
# space, or a quote character in the mktemp template, would otherwise change the program that runs.
$PY -c '
import sys
from lab.corpus.d5_verification import build_d5_fixtures
from lab.track_g.adapters.differential import nf_inputs
open(sys.argv[1] + "/lines.txt", "w").write("\n".join(nf_inputs(build_d5_fixtures())) + "\n")
' "$T"
NODE_PATH="$T/node_modules" node lab/track_g/adapters/node_forge/verify.js < "$T/lines.txt" | tail -n +2 > "$T/verdicts.txt"
$PY -c '
import sys
from lab.track_g.adapters.differential import nf_write_cache
t = sys.argv[1]
L = open(t + "/lines.txt").read().splitlines(); V = open(t + "/verdicts.txt").read().splitlines()
print(nf_write_cache(L, V))
' "$T"
