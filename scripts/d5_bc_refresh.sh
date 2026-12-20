#!/usr/bin/env bash
# Re-run the D5 fixtures through Bouncy Castle (ecclab/bc image) and commit the verdict log
# lab/track_g/adapters/bc/verdicts.json. Fixture generation runs in ecclab/lab (needs its pinned pyca); BC runs in ecclab/bc.
set -euo pipefail
cd "$(dirname "$0")/.."
D="${DOCKER:-docker}"
UG="$(id -u):$(id -g)"
T="$(mktemp -d .bc-refresh.XXXX)"; trap 'rm -rf "$T"' EXIT
$D build -q -f deploy/docker/bc.Dockerfile -t ecclab/bc .
# An ARRAY, not a string: a repo path containing a space must stay ONE `-v` argument, which an unquoted
# expansion of a string cannot do. $D stays unquoted on purpose (it may be two words: `sudo docker`).
LAB=($D run --rm --init --user "$UG" -v "$PWD:/w" -w /w ecclab/lab)
# The temp dir travels as an ARGUMENT (sys.argv), never interpolated into the Python source: a path with a
# space, or a quote character in the mktemp template, would otherwise change the program that runs.
"${LAB[@]}" python -c '
import sys
from lab.corpus.d5_verification import build_d5_fixtures
from lab.track_g.adapters.differential import bc_inputs
open(sys.argv[1] + "/lines.txt", "w").write("\n".join(bc_inputs(build_d5_fixtures())) + "\n")
' "$T"
$D run --rm -i ecclab/bc < "$T/lines.txt" | tail -n +2 > "$T/verdicts.txt"
"${LAB[@]}" python -c '
import sys
from lab.track_g.adapters.differential import bc_write_cache
t = sys.argv[1]
L = open(t + "/lines.txt").read().splitlines(); V = open(t + "/verdicts.txt").read().splitlines()
print(bc_write_cache(L, V))
' "$T"
