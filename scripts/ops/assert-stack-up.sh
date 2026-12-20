#!/usr/bin/env bash
# `docker compose up -d --wait` returns 0 as soon as every container is `running` (or `healthy`) at the instant it
# samples them. A service that crash-loops under `restart: unless-stopped` is "running" for a few hundred
# milliseconds at a time, so `--wait` can return 0 while the stack is unusable — measured on 2026-12-20: the edge
# could not mkdir() /var/cache/nginx/client_temp as a non-root uid, `make lab-up` printed "profile=standard up" and
# exited 0, and only the in-stack e2e noticed. `make lab-up` runs this gate right after `--wait`.
#
# What it requires:
#   1. every expected service has exactly one container in the compose project;
#   2. every long-running service is `running`, not `restarting`, and `healthy` when it declares a healthcheck;
#   3. the one-shot service (ONESHOT_SERVICES, default `deployer`) finished with exit code 0;
#   4. nothing restarts during a short observation window — RestartCount must not move, so a crash-loop that
#      happens to be up when we look is caught too (the state rules are re-checked after the window);
#   5. the published HTTPS edge answers /api/health/live: the product path, not just a live process.
#
# Usage: assert-stack-up.sh <compose-project> <service>...
# Env:   DOCKER              (default: docker, or `sudo docker` when the socket is not usable)
#        ONESHOT_SERVICES    (default: deployer)      ONESHOT_WAIT_SECONDS (default 60)
#        OBSERVE_SECONDS     (default 3; 0 skips the window)
#        EDGE_PORT           (default 8443)           EDGE_BIND            (default 127.0.0.1)
#        EDGE_PROBE          (default 1; 0 skips the HTTPS probe — nothing else is relaxed)
set -euo pipefail

PROJECT="${1:?usage: assert-stack-up.sh <compose-project> <service>...}"
shift
[ "$#" -gt 0 ] || { echo "assert-stack-up: no expected services given" >&2; exit 2; }

DOCKER="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
ONESHOT_SERVICES="${ONESHOT_SERVICES:-deployer}"
OBSERVE_SECONDS="${OBSERVE_SECONDS:-3}"
EDGE_PORT="${EDGE_PORT:-8443}"
EDGE_BIND="${EDGE_BIND:-127.0.0.1}"
EDGE_PROBE="${EDGE_PROBE:-1}"

fail() { echo "STACK NOT UP: $*" >&2; exit 1; }

# One line per container of the project:
#   <service>|<name>|<status>|<restarting>|<exit code>|<restart count>|<health>
# shellcheck disable=SC2086
snapshot() {
  local ids id
  ids=$($DOCKER ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.ID}}')
  for id in $ids; do
    # shellcheck disable=SC2086
    $DOCKER inspect -f \
      '{{index .Config.Labels "com.docker.compose.service"}}|{{.Name}}|{{.State.Status}}|{{.State.Restarting}}|{{.State.ExitCode}}|{{.RestartCount}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' \
      "$id"
  done
}

check_states() {
  local snap="$1" svc name status restarting exitcode restarts health
  while IFS='|' read -r svc name status restarting exitcode restarts health; do
    [ -n "$svc" ] || continue
    name="${name#/}"
    case " $ONESHOT_SERVICES " in
      *" $svc "*)
        [ "$status" = "exited" ] && [ "$exitcode" = "0" ] \
          || fail "$name (one-shot service $svc) is $status with exit code $exitcode — expected exited 0"
        ;;
      *)
        [ "$status" = "running" ] || fail "$name is $status (exit code $exitcode) — expected running"
        [ "$restarting" = "false" ] || fail "$name is restarting — the container is crash-looping"
        case "$health" in
          healthy|none) ;;
          *) fail "$name health is $health — expected healthy" ;;
        esac
        ;;
    esac
  done <<< "$snap"
}

# True while a one-shot service has not finished yet: `--wait` may return while the deployer is still deploying,
# and that is not a failure — but the gate must not judge the stack before it is done.
pending_oneshot() {
  local snap="$1" svc name status restarting exitcode restarts health
  while IFS='|' read -r svc name status restarting exitcode restarts health; do
    [ -n "$svc" ] || continue
    case " $ONESHOT_SERVICES " in
      *" $svc "*) [ "$status" = "exited" ] || return 0 ;;
    esac
  done <<< "$snap"
  return 1
}

first="$(snapshot)" || fail "cannot read the containers of compose project $PROJECT"

for _ in $(seq 1 "${ONESHOT_WAIT_SECONDS:-60}"); do
  pending_oneshot "$first" || break
  sleep 1
  first="$(snapshot)" || fail "cannot re-read the containers of compose project $PROJECT"
done

for svc in "$@"; do
  n=$(printf '%s\n' "$first" | awk -F'|' -v s="$svc" '$1 == s' | wc -l | tr -d ' ')
  [ "$n" = "1" ] || fail "service $svc has $n containers in project $PROJECT — expected exactly 1"
done

check_states "$first"

if [ "$OBSERVE_SECONDS" != "0" ]; then
  sleep "$OBSERVE_SECONDS"
  second="$(snapshot)" || fail "cannot re-read the containers of compose project $PROJECT"
  check_states "$second"
  while IFS='|' read -r svc name status restarting exitcode restarts health; do
    [ -n "$svc" ] || continue
    before=$(printf '%s\n' "$first" | awk -F'|' -v s="$svc" '$1 == s { print $6 }')
    [ "$before" = "$restarts" ] \
      || fail "${name#/} restarted during the ${OBSERVE_SECONDS}s observation window (RestartCount $before -> $restarts)"
  done <<< "$second"
fi

if [ "$EDGE_PROBE" != "0" ]; then
  host="$EDGE_BIND"
  if [ "$host" = "0.0.0.0" ]; then host="127.0.0.1"; fi
  command -v curl >/dev/null 2>&1 || fail "curl is not installed; install it or run with EDGE_PROBE=0"
  ok=0
  for _ in $(seq 1 30); do
    if curl -fsk "https://$host:$EDGE_PORT/api/health/live" >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = "1" ] || fail "https://$host:$EDGE_PORT/api/health/live did not answer within 30s"
fi

echo "stack state OK (project=$PROJECT, $# services, edge probe=${EDGE_PROBE})"
