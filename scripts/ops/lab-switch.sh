#!/usr/bin/env bash
# Sequential fault-profile switch for demos (design 6.2b, Proposal 7.4/7.10). ONE profile runs at a time:
# no hot toggling, no DApp switch, no two profiles side by side. Target ~40s.
# Usage: scripts/ops/lab-switch.sh <profile>      (normally via `make lab-switch PROFILE=<profile>`)
set -euo pipefail
cd "$(dirname "$0")/../.."
NEW="${1:?profile: standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy}"
[ -f "deploy/profiles/$NEW.yaml" ] || { echo "unknown profile: $NEW" >&2; exit 2; }
STATE=runtime/current-profile
OLD="$(cat "$STATE" 2>/dev/null || true)"
MAKE_BIN="${MAKE:-make}"
DRY="${LAB_SWITCH_DRY_RUN:-0}"
run() { if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi; }

# STEP export-evidence: keep the OLD profile's evidence (runs/ + corpus, DB dump if up) under runs/ before it is wiped.
if [ -n "$OLD" ]; then
  run bash scripts/ops/backup.sh "runs/switch/${OLD}-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
fi

# STEP lab-down: stop the old stack (project ecclab-<old>); its volumes go, evidence is already exported.
if [ -n "$OLD" ]; then
  run "$MAKE_BIN" reset-demo PROFILE="$OLD"   # = lab-down -v, scoped to the OLD project
fi

# STEP chain-reset-clean: clean chain snapshot. Anvil is in-memory, so stop + drop the stale manifest = fresh chain;
# the new stack's deployer re-deploys and re-seeds. DB schema (search_path=<new>), secrets and corpus are per-profile.
run bash scripts/chain/down.sh
run rm -f deployments/31337.json

# STEP lab-up: start the NEW profile (seeds runtime/secrets/<new>, waits for compose healthchecks).
run "$MAKE_BIN" lab-up PROFILE="$NEW"
run bash -c "mkdir -p runtime && printf '%s\n' '$NEW' > $STATE"

# STEP healthcheck: edge -> api liveness through the HTTPS edge (self-signed lab cert).
if [ "$DRY" != 1 ]; then
  for _ in $(seq 1 30); do
    curl -fsk https://127.0.0.1:8443/api/health/live >/dev/null 2>&1 && ok=1 && break
    sleep 2
  done
  [ "${ok:-0}" = 1 ] || { echo "healthcheck failed for profile=$NEW" >&2; exit 1; }
else
  echo "+ curl -fsk https://127.0.0.1:8443/api/health/live"
fi

# STEP control tắt: which single control this profile switches off.
CTRL="$(python3 -c "import sys,yaml;print(', '.join(yaml.safe_load(open(sys.argv[1])).get('disabled_controls') or []) or 'không')" "deploy/profiles/$NEW.yaml" 2>/dev/null \
  || sed -n 's/^disabled_controls: *\[\(.*\)\]/\1/p' "deploy/profiles/$NEW.yaml" | sed 's/^$/không/')"
echo "profile=$NEW · control tắt: ${CTRL:-không}"
