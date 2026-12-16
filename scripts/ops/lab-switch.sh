#!/usr/bin/env bash
# Sequential fault-profile switch for demos (design 6.2b, Proposal 7.4/7.10). ONE profile runs at a time:
# no hot toggling, no DApp switch, no two profiles side by side. Target ~40s.
# Usage: scripts/ops/lab-switch.sh <profile>      (normally via `make lab-switch PROFILE=<profile>`)
set -euo pipefail
cd "$(dirname "$0")/../.."
NEW="${1:?profile: standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy}"
[ -f "deploy/profiles/$NEW.yaml" ] || { echo "unknown profile: $NEW" >&2; exit 2; }
STATE=runtime/current-profile
DOCKER="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
PROFILES="standard fixed D_missing_validation E_nonce_bias F_vulnerable_build G_weak_policy"
OLD="$(cat "$STATE" 2>/dev/null || true)"
if [ -z "$OLD" ]; then
  # No state file (stack was started some other way): detect a running ecclab-<profile> project, never skip silently.
  RUNNING=""
  for p in $PROFILES; do
    n="$(echo "$p" | tr A-Z a-z)"
    if [ -n "$($DOCKER ps -q --filter "label=com.docker.compose.project=ecclab-$n" 2>/dev/null)" ]; then RUNNING="$RUNNING $p"; fi
  done
  set -- $RUNNING
  case $# in
    0) ;;
    1) OLD="$1"; echo "no $STATE; detected running profile=$OLD" ;;
    *) echo "no $STATE and several stacks running ($RUNNING ); run make lab-down PROFILE=<p> for each, then retry" >&2; exit 1 ;;
  esac
fi
if [ -n "$OLD" ] && [ -z "$($DOCKER ps -q --filter "label=com.docker.compose.project=ecclab-$(echo "$OLD" | tr A-Z a-z)" 2>/dev/null)" ]; then
  # stale state file (lab-down / crash / reboot): nothing live to export or tear down -> do not abort the switch
  echo "stale $STATE (profile=$OLD is not running); skipping export/down for it"
  OLD=""
fi
MAKE_BIN="${MAKE:-make}"
DRY="${LAB_SWITCH_DRY_RUN:-0}"
run() { if [ "$DRY" = 1 ]; then echo "+ $*"; else "$@"; fi; }
# `sudo make lab-switch` runs this script as root: evidence and state files belong to the INVOKING user (SUDO_UID).
INVOKER="${SUDO_UID:-$(id -u)}:${SUDO_GID:-$(id -g)}"
own() { if [ -n "${SUDO_UID:-}" ]; then chown -R "$INVOKER" "$@"; fi; }

# STEP export-evidence: keep the OLD profile's evidence (runs/ + corpus, DB dump if up) under runs/ before it is wiped.
if [ -n "$OLD" ]; then
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  OUT="runs/switch/${OLD}-${TS}.tar.gz"
  run mkdir -p runs/switch
  # evidence tarball built in the lab image (everything runs in Docker), bind-mounting the worktree
  run $DOCKER run --rm --init --user "$INVOKER" -v "$PWD":/w -w /w ecclab/lab python -m lab.ops.backup "$OUT"
  # DB dump from the OLD project's db container; a failure aborts the switch (evidence must not be lost silently).
  # compose is invoked exactly as the Makefile does (project name + env file: sudo strips the environment).
  if [ "$DRY" = 1 ]; then
    echo "+ docker compose exec -T db pg_dump (project ecclab-$OLD) > ${OUT%.tar.gz}.sql"
  else
    COMPOSE_LINE="$("$MAKE_BIN" --no-print-directory print-compose PROFILE="$OLD")"
    # eval: the line carries shell quoting (project name, env-file path) from the Makefile
    if ! eval "$COMPOSE_LINE exec -T db pg_dump -U ecclab ecclab" > "${OUT%.tar.gz}.sql"; then
      echo "ERROR: DB dump of profile=$OLD failed; aborting switch before teardown (evidence kept running)." >&2
      rm -f "${OUT%.tar.gz}.sql"; exit 1
    fi
    own runs   # runs/ and everything the switch wrote under it belong to the operator
  fi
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
own runtime/current-profile

# STEP healthcheck: edge -> api liveness through the HTTPS edge (self-signed lab cert, loopback only).
if [ "$DRY" != 1 ]; then
  for _ in $(seq 1 30); do
    curl -fsk "https://127.0.0.1:${EDGE_PORT:-8443}/api/health/live" >/dev/null 2>&1 && ok=1 && break
    sleep 2
  done
  [ "${ok:-0}" = 1 ] || { echo "healthcheck failed for profile=$NEW" >&2; exit 1; }
else
  echo "+ curl -fsk https://127.0.0.1:${EDGE_PORT:-8443}/api/health/live"
fi

# STEP control tắt: which single control this profile switches off.
CTRL="$(python3 -c "import sys,yaml;print(', '.join(yaml.safe_load(open(sys.argv[1])).get('disabled_controls') or []) or 'không')" "deploy/profiles/$NEW.yaml" 2>/dev/null \
  || sed -n 's/^disabled_controls: *\[\(.*\)\]/\1/p' "deploy/profiles/$NEW.yaml" | sed 's/^$/không/')"
echo "profile=$NEW · control tắt: ${CTRL:-không}"
