#!/usr/bin/env bash
# Re-run the D5 fixtures through node-forge@1.3.3 and commit the verdict log
# lab/track_g/adapters/node_forge/verdicts.json. Requires npm network access the first time;
# tests replay the committed log and never need node-forge installed.
set -euo pipefail
cd "$(dirname "$0")/.."
T="$(mktemp -d "${TMPDIR:-/tmp}/nf-refresh.XXXX")"; trap 'rm -rf "$T"' EXIT
( cd "$T" && npm init -y >/dev/null 2>&1 && npm install --no-audit --no-fund node-forge@1.3.3 >/dev/null 2>&1 )
PY="${PYTHON:-python}"
$PY -c "
from lab.corpus.d5_verification import build_d5_fixtures
from lab.track_g.adapters.differential import nf_inputs
open('$T/lines.txt','w').write('\n'.join(nf_inputs(build_d5_fixtures()))+'\n')"
NODE_PATH="$T/node_modules" node lab/track_g/adapters/node_forge/verify.js < "$T/lines.txt" | tail -n +2 > "$T/verdicts.txt"
$PY -c "
from lab.track_g.adapters.differential import nf_write_cache
L=open('$T/lines.txt').read().splitlines(); V=open('$T/verdicts.txt').read().splitlines()
print(nf_write_cache(L,V))"
