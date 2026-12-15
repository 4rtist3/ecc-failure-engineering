#!/usr/bin/env bash
# Re-run the D5 fixtures through Bouncy Castle (ecclab/bc image) and commit the verdict log
# lab/track_g/adapters/bc/verdicts.json. Fixture generation runs in ecclab/lab (needs its pinned pyca); BC runs in ecclab/bc.
set -euo pipefail
cd "$(dirname "$0")/.."
D="${DOCKER:-docker}"
UG="$(id -u):$(id -g)"
T="$(mktemp -d .bc-refresh.XXXX)"; trap 'rm -rf "$T"' EXIT
$D build -q -f deploy/docker/bc.Dockerfile -t ecclab/bc .
LAB="$D run --rm --init --user $UG -v $PWD:/w -w /w ecclab/lab"
$LAB python -c "
from lab.corpus.d5_verification import build_d5_fixtures
from lab.track_g.adapters.differential import bc_inputs
open('$T/lines.txt','w').write('\n'.join(bc_inputs(build_d5_fixtures()))+'\n')"
$D run --rm -i ecclab/bc < "$T/lines.txt" | tail -n +2 > "$T/verdicts.txt"
$LAB python -c "
from lab.track_g.adapters.differential import bc_write_cache
L=open('$T/lines.txt').read().splitlines(); V=open('$T/verdicts.txt').read().splitlines()
print(bc_write_cache(L,V))"
