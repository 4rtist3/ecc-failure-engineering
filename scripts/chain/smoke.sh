#!/usr/bin/env bash
# Integration smoke test for M2 on a fresh anvil chain. Keys are anvil's PUBLIC default dev keys.
set -euo pipefail
cd "$(dirname "$0")/../.."
. scripts/chain/lib.sh
RPC=$(lab_rpc)
PK_OWNER=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d   # anvil #1
PK_RELAYER=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a # anvil #2
GOLDEN=0x5FbDB2315678afecb367f032d93F642f64180aa3
fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }
j() { python3 -c "import json,sys;d=json.load(open('deployments/31337.json'));print(eval('d'+sys.argv[1]))" "$1"; }

bash scripts/chain/reset.sh >/dev/null
[ -f deployments/31337.json ] || fail "no deployment manifest"
ROUTER=$(j "['router']"); POOL=$(j "['pool']"); A=$(j "['tokenA']['address']"); B=$(j "['tokenB']['address']")
[ "$(echo "$ROUTER" | tr A-F a-f)" = "$(echo "$GOLDEN" | tr A-F a-f)" ] || fail "router $ROUTER != golden $GOLDEN"
[ "$(cast call "$ROUTER" 'pool()(address)' --rpc-url $RPC)" = "$(cast to-check-sum-address "$POOL")" ] || fail "router.pool mismatch"
RES=$(cast call "$POOL" 'getReserves()(uint112,uint112)' --rpc-url $RPC | head -1 | awk '{print $1}')
[ "$RES" != "0" ] || fail "pool not seeded"

OWNER=$(cast wallet address --private-key $PK_OWNER)
cast send "$A" 'approve(address,uint256)' "$ROUTER" "$(cast max-uint)" --private-key $PK_OWNER --rpc-url $RPC >/dev/null
NONCE=$(cast call "$ROUTER" 'nonces(address)(uint256)' "$OWNER" --rpc-url $RPC)
[ "$NONCE" = "0" ] || fail "fresh chain nonce is $NONCE"
DEADLINE=$(( $(cast block latest --field timestamp --rpc-url $RPC) + 600 ))
TYPED=$(mktemp)
# The file holds a signed EIP-712 order: a failed run (this script is re-run while debugging) must not leave
# it behind in /tmp, so remove it on EVERY exit, not only on the success path below.
trap 'rm -f "$TYPED"' EXIT
cat > "$TYPED" <<JSON
{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
"SwapOrder":[{"name":"owner","type":"address"},{"name":"tokenIn","type":"address"},{"name":"tokenOut","type":"address"},{"name":"amountIn","type":"uint256"},{"name":"minAmountOut","type":"uint256"},{"name":"recipient","type":"address"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},
"primaryType":"SwapOrder","domain":{"name":"ECCLabSwapRouter","version":"1","chainId":31337,"verifyingContract":"$ROUTER"},
"message":{"owner":"$OWNER","tokenIn":"$A","tokenOut":"$B","amountIn":"1000000000000000000","minAmountOut":"1","recipient":"$OWNER","nonce":"0","deadline":"$DEADLINE"}}
JSON
SIG=$(cast wallet sign --data --from-file "$TYPED" --private-key $PK_OWNER)
rm -f "$TYPED"
ORDER="($OWNER,$A,$B,1000000000000000000,1,$OWNER,0,$DEADLINE)"
SIGT='executeSwap((address,address,address,uint256,uint256,address,uint256,uint256),bytes)'
TX=$(cast send "$ROUTER" "$SIGT" "$ORDER" "$SIG" --private-key $PK_RELAYER --rpc-url $RPC --json)
echo "$TX" | python3 -c "import json,sys;t=json.load(sys.stdin);assert t['status'] in ('0x1',1),t['status']" || fail "swap tx failed"
TOPIC=$(cast keccak 'SwapExecuted(bytes32,address,address,address,address,uint256,uint256,uint256)')
echo "$TX" | grep -qi "${TOPIC#0x}" || fail "SwapExecuted not in receipt"
[ "$(cast call "$ROUTER" 'nonces(address)(uint256)' "$OWNER" --rpc-url $RPC)" = "1" ] || fail "nonce not 1"
if cast send "$ROUTER" "$SIGT" "$ORDER" "$SIG" --private-key $PK_RELAYER --rpc-url $RPC >/dev/null 2>&1; then
  fail "replay succeeded"
fi
GENESIS=$(cast block 0 --field hash --rpc-url $RPC)
[ "$(j "['genesisHash']")" = "$GENESIS" ] || fail "manifest genesisHash does not match running chain"

# A fresh anvil must not inherit the previous chain's manifest.
bash scripts/chain/down.sh
bash scripts/chain/up.sh >/dev/null
[ ! -f deployments/31337.json ] || fail "stale manifest survived a fresh anvil start"
bash scripts/chain/down.sh
echo "SMOKE OK router=$ROUTER pool=$POOL"
