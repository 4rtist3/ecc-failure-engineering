#!/usr/bin/env bash
# U07 in-stack: drive the DApp client flow (tests/e2e/dapp-swap.ts) INSIDE the running compose stack, through the
# published HTTPS edge, so the whole product path runs on the lab networks:
#   DApp client modules -> edge (TLS, container :8443) -> api -> relayer -> chain -> indexer -> db
# and the receipt is then re-read on the chain. Requires `make lab-up PROFILE=<p>` to be up; nothing in the stack is
# reconfigured or restarted.
#
# The client is a throw-away container (--rm) attached to the PUBLIC `edge` zone (where a browser would sit) plus
# `rpc` (it must sign an approve transaction and read the chain; the chain is deliberately not published). Both
# networks keep it inside the lab: `edge` has IP masquerade disabled and `rpc` is internal. It is not a service of
# the stack: it is gone when this script exits.
#
# The lab edge certificate is self-signed for ecclab.local (scripts/ops/gen-certs.sh), so the client resolves that
# name to the edge container and trusts ONLY that certificate through NODE_EXTRA_CA_CERTS — TLS verification stays on.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
PROFILE="${PROFILE:-standard}"
PROJECT="ecclab-$(printf '%s' "$PROFILE" | tr 'A-Z' 'a-z')"
EDGE_PORT="${EDGE_PORT:-8443}"      # HOST-published port (host-side re-read only); inside the network the edge is :8443
DOCKER="${DOCKER:-$(docker info >/dev/null 2>&1 && echo docker || echo sudo docker)}"
fail() { echo "STACK E2E FAIL: $*" >&2; exit 1; }

for svc in api relayer indexer chain edge; do
  # shellcheck disable=SC2086
  $DOCKER ps --format '{{.Names}}' | grep -qx "${PROJECT}-${svc}-1" \
    || fail "${PROJECT}-${svc}-1 is not running — start the stack first: make lab-up PROFILE=$PROFILE"
done
[ -f deploy/certs/edge.crt ] || fail "deploy/certs/edge.crt missing — run scripts/ops/gen-certs.sh (lab-only self-signed cert)"
# shellcheck disable=SC2086
EDGE_IP=$($DOCKER inspect -f "{{(index .NetworkSettings.Networks \"${PROJECT}_edge\").IPAddress}}" "${PROJECT}-edge-1")
[ -n "$EDGE_IP" ] || fail "cannot resolve the edge address on network ${PROJECT}_edge"
# shellcheck disable=SC2086
$DOCKER image inspect ecclab/backend:test >/dev/null 2>&1 || {
  echo "== building ecclab/backend:test (missing) =="
  # shellcheck disable=SC2086
  $DOCKER build -f services/backend/Dockerfile --target test -t ecclab/backend:test . || fail "cannot build ecclab/backend:test"
}

echo "== DApp flow inside the stack (client -> edge :8443 -> api -> relayer -> chain -> indexer) =="
echo "   profile=$PROFILE project=$PROJECT edge=${EDGE_IP}:8443 (as ecclab.local) rpc=http://chain:8545"
# shellcheck disable=SC2086
OUT=$($DOCKER run --rm --init \
  --network "${PROJECT}_edge" --network "${PROJECT}_rpc" \
  --add-host "ecclab.local:${EDGE_IP}" \
  -v "$ROOT":/src:ro \
  -v "$ROOT/deploy/certs/edge.crt:/certs/edge.crt:ro" \
  -e BACKEND_URL="https://ecclab.local:8443/api" \
  -e RPC_URL="http://chain:8545" \
  -e NODE_EXTRA_CA_CERTS=/certs/edge.crt \
  ecclab/backend:test bash /src/deploy/docker/stack-e2e.sh) || { printf '%s\n' "$OUT"; fail "DApp flow failed"; }
printf '%s\n' "$OUT"
printf '%s\n' "$OUT" | grep -q '^DAPP E2E OK' || fail "the client flow did not report OK"

ORDER=$(printf '%s\n' "$OUT" | sed -n 's/.*DAPP E2E order=\(0x[0-9a-f]\{64\}\).*/\1/p' | head -1)
TX=$(printf '%s\n' "$OUT" | sed -n 's/.* tx=\(0x[0-9a-f]\{64\}\).*/\1/p' | head -1)
[ -n "$ORDER" ] || fail "no order hash in the client output"
[ -n "$TX" ] || fail "no transaction hash in the client output (order never confirmed)"

echo "== order re-read through the published edge =="
VIEW=$(curl -fsk "https://127.0.0.1:${EDGE_PORT}/api/orders/${ORDER}") || fail "order ${ORDER} not readable through the edge"
echo "$VIEW"
printf '%s\n' "$VIEW" | grep -q '"status":"confirmed"' || fail "order status is not confirmed"
printf '%s\n' "$VIEW" | grep -q "\"txHash\":\"${TX}\"" || fail "the order view does not carry the transaction the client saw"

echo "== receipt re-read on the chain (1 order -> 1 receipt) =="
# shellcheck disable=SC2086
RCPT=$($DOCKER exec "${PROJECT}-chain-1" cast receipt "$TX" --rpc-url http://127.0.0.1:8545 --json) || fail "no receipt for ${TX}"
printf '%s\n' "$RCPT" | grep -q '"status":"0x1"' || fail "receipt ${TX} is not a success"
# shellcheck disable=SC2086
TOPIC=$($DOCKER exec "${PROJECT}-chain-1" cast keccak 'SwapExecuted(bytes32,address,address,address,address,uint256,uint256,uint256)')
N=$(printf '%s\n' "$RCPT" | grep -o "${TOPIC#0x}" | wc -l | tr -d ' ')
[ "$N" = "1" ] || fail "expected exactly 1 SwapExecuted log in the receipt, found ${N}"
echo "   tx=${TX} status=0x1 SwapExecuted logs=${N}"

echo "STACK E2E OK profile=${PROFILE} order=${ORDER} tx=${TX}"
