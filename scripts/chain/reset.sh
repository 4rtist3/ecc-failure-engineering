#!/usr/bin/env bash
# Fresh chain: stop anvil, drop the old manifest, start anvil, deploy, seed, stamp git commit.
# Deployer = anvil #0 (public dev key). Anvil state is in-memory, so a restart is a clean chain.
set -euo pipefail
cd "$(dirname "$0")/../.."
PK_DEPLOYER=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
bash scripts/chain/down.sh
rm -f deployments/31337.json
bash scripts/chain/up.sh
trap 'rm -f deployments/31337.json' ERR
(cd contracts && forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --private-key $PK_DEPLOYER --broadcast -q)
(cd contracts && forge script script/Seed.s.sol --rpc-url http://127.0.0.1:8545 --private-key $PK_DEPLOYER --broadcast -q)
ROUTER=$(python3 -c "import json;print(json.load(open('deployments/31337.json'))['router'])")
if [ "$(cast code "$ROUTER" --rpc-url http://127.0.0.1:8545)" = "0x" ]; then
  rm -f deployments/31337.json
  echo "deploy did not land on chain; manifest removed" >&2; exit 1
fi
GENESIS=$(cast block 0 --field hash --rpc-url http://127.0.0.1:8545) python3 - <<'PY'
import json, os, subprocess
p = "deployments/31337.json"
d = json.load(open(p))
d["genesisHash"] = os.environ["GENESIS"]
d["gitCommit"] = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or "unknown"
json.dump(d, open(p, "w"), indent=2)
PY
trap - ERR
echo "deployed: $(python3 -c "import json;print(json.load(open('deployments/31337.json'))['router'])")"
