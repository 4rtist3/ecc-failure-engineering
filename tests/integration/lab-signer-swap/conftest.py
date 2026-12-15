"""Fixture for the Task 12 on-chain impact/rotation tests.

Reuses the project's OWN chain bootstrap (`scripts/chain/{reset,down}.sh`: anvil + forge
Deploy.s.sol + Seed.s.sol -> deployments/31337.json) rather than inventing a new one. If no
chain is already reachable (RPC_URL / runtime/anvil.rpc) and the local `forge`/`anvil`/`cast`
toolchain isn't on PATH to self-bootstrap one (e.g. inside the `ecclab/lab` container, which
ships Python only — see deploy/docker/lab.Dockerfile), the fixture SKIPS with a precise reason
instead of silently reporting a pass. See scripts/chain/smoke.sh for the equivalent bash+cast
flow this Python harness parallels.
"""

import json
import os
import subprocess
from pathlib import Path

import pytest

from lab.common.chain_rpc import ChainRPC, JsonRpcError

ROOT = Path(__file__).resolve().parents[3]
DEPLOYMENTS = Path(os.environ.get("LAB_DEPLOYMENTS", ROOT / "deployments" / "31337.json"))


def _rpc_url() -> str:
    if os.environ.get("RPC_URL"):
        return os.environ["RPC_URL"]
    rpc_file = ROOT / "runtime" / "anvil.rpc"
    if rpc_file.exists():
        return rpc_file.read_text().strip()
    return "http://127.0.0.1:8545"


def _reachable(url: str) -> bool:
    try:
        ChainRPC(url).chain_id()
        return True
    except JsonRpcError:
        return False


@pytest.fixture(scope="session")
def lab_chain():
    url = _rpc_url()
    bootstrapped_here = False
    if not (_reachable(url) and DEPLOYMENTS.exists()):
        try:
            subprocess.run(
                ["bash", "scripts/chain/reset.sh"], cwd=ROOT, check=True,
                capture_output=True, text=True, timeout=180,
            )
            bootstrapped_here = True
        except FileNotFoundError as exc:
            pytest.skip(f"live lab chain unavailable: cannot run scripts/chain/reset.sh ({exc})")
        except subprocess.CalledProcessError as exc:
            pytest.skip(
                "live lab chain unavailable: scripts/chain/reset.sh failed "
                f"(rc={exc.returncode}); stderr={exc.stderr[-2000:]!r}. "
                "Likely no anvil/forge/cast toolchain on PATH in this environment."
            )
        except subprocess.TimeoutExpired:
            pytest.skip("live lab chain unavailable: scripts/chain/reset.sh timed out")
        url = _rpc_url()
        if not _reachable(url):
            pytest.skip(f"live lab chain unavailable: no RPC reachable at {url} after bootstrap attempt")

    if not DEPLOYMENTS.exists():
        pytest.skip(f"deployments manifest missing at {DEPLOYMENTS}: contracts not deployed")

    manifest = json.loads(DEPLOYMENTS.read_text())
    yield {"rpc": ChainRPC(url), "manifest": manifest}

    if bootstrapped_here:
        subprocess.run(["bash", "scripts/chain/down.sh"], cwd=ROOT, check=False)
