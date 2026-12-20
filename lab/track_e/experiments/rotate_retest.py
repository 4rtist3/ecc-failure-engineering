"""Track E key-rotation re-test (Proposal §7.10): rotate the lab signer key away from a
compromised one and prove the rotation actually revokes it on-chain.

The Router (contracts/src/SwapRouter.sol) has no separate signer registry: its only
authorization mechanism is `ECDSA.recover(digest) == o.owner` plus the owner's ERC20
allowance to the Router (`safeTransferFrom`). So "rotating the lab key" here means exactly
what the task ruling says to use: revoke the OLD key's allowance and grant the NEW key one.
After that, an order signed with the old key is still a VALID signature (the key itself is not
"deleted"), but the Router's `safeTransferFrom` has nothing to pull — the transaction reverts.
This module re-tests both halves (old key rejected, new key accepted) against a live chain and
records the evidence as a run manifest, the same pattern lab/track_e/experiments/run_e.py uses.
A control order signed by the OLD key is submitted BEFORE the rotation and must be accepted, so the
rejection measured afterwards is attributable to the revoke and to nothing else.

Chain bootstrap/deploy are reused as-is: pass the RPC URL and deployments manifest of an already
running lab chain (e.g. scripts/chain/reset.sh, or the compose `chain`+`deployer` services) —
this module never starts anvil or deploys contracts itself.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from eth_account import Account
from eth_account.signers.local import LocalAccount

from lab.common.chain_rpc import (
    ChainRPC, erc20_allowance, erc20_approve, erc20_balance_of, faucet_drip,
    router_execute_swap, router_nonce, tx_ok,
)
from lab.common.eip712 import swap_order_digest
from lab.common.paths import new_run_dir

ONE_ETH = 10**18
DEFAULT_AMOUNT_IN = 10**18  # 1 LBA (tokenA, 18 decimals)


def _domain(router_addr: str, chain_id: int) -> dict:
    return {"name": "ECCLabSwapRouter", "version": "1", "chainId": str(chain_id), "verifyingContract": router_addr}


def _checked_chain_id(rpc: ChainRPC, manifest: dict) -> int:
    """The chain id the Router was deployed on (deployments manifest), verified against the live chain.

    The EIP-712 domain carries this id, so signing under the wrong one makes EVERY order fail the
    Router's `ECDSA.recover` — a silent `rotation_retest_passed: false` with no cause. Checked up front.
    """
    try:
        deployed_on = int(manifest["chainId"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError(f"deployments manifest has no usable chainId: {manifest.get('chainId')!r}") from exc
    live = rpc.chain_id()
    if live != deployed_on:
        raise RuntimeError(f"chain id mismatch: manifest says {deployed_on}, RPC reports {live}; "
                           "orders signed here would not match the Router's EIP-712 domain")
    return deployed_on


def _sign_order(domain: dict, order: dict, private_key) -> str:
    digest = swap_order_digest(domain, order)
    return Account.unsafe_sign_hash(digest, private_key).signature.hex()


def _order(owner: str, token_in: str, token_out: str, recipient: str, nonce: int, deadline: int, amount_in: int) -> dict:
    return {
        "owner": owner, "tokenIn": token_in, "tokenOut": token_out,
        "amountIn": str(amount_in), "minAmountOut": "1",
        "recipient": recipient, "nonce": str(nonce), "deadline": str(deadline),
    }


def _fund_and_approve(rpc: ChainRPC, manifest: dict, token: str, account: LocalAccount, funder_key: str) -> None:
    rpc.set_balance(account.address, ONE_ETH)
    receipt = faucet_drip(rpc, manifest["faucet"], funder_key, account.address)
    if not tx_ok(receipt):
        raise RuntimeError(f"faucet drip failed for {account.address}: {receipt}")
    receipt = erc20_approve(rpc, token, account.key, manifest["router"], 2**256 - 1)
    if not tx_ok(receipt):
        raise RuntimeError(f"approve failed for {account.address}: {receipt}")


def rotate_and_retest(
    rpc_url: str,
    manifest: dict,
    old_private_key,
    *,
    relayer_key: str,
    new_private_key=None,
    amount_in: int = DEFAULT_AMOUNT_IN,
) -> dict[str, Any]:
    """Rotate away from `old_private_key` (e.g. a Track E-recovered lab key) to a new key,
    revoking the old key's token allowance, then re-test both: the old key's order must now be
    REJECTED and the new key's order must be ACCEPTED. Returns an evidence dict; raises only on
    environment failures (chain-id mismatch, fund/approve steps), never on the rotation outcome
    itself — a failed re-test is recorded, not swallowed (the whole point is to observe it).

    The evidence also carries the pre-rotation control: an order of the OLD key submitted BEFORE the
    revoke, which must be accepted. Without it `old_key_order_rejected` could not be attributed to
    the rotation, so `rotation_retest_passed` is false whenever that control fails.
    """
    rpc = ChainRPC(rpc_url)
    router = manifest["router"]
    token_in, token_out = manifest["tokenA"]["address"], manifest["tokenB"]["address"]
    chain_id = _checked_chain_id(rpc, manifest)

    old_acct = Account.from_key(old_private_key)
    new_acct = Account.from_key(new_private_key) if new_private_key is not None else Account.create()

    _fund_and_approve(rpc, manifest, token_in, old_acct, relayer_key)
    _fund_and_approve(rpc, manifest, token_in, new_acct, relayer_key)
    allowance_before_rotation = erc20_allowance(rpc, token_in, old_acct.address, router)

    deadline = rpc.block_timestamp() + 600
    domain = _domain(router, chain_id)

    # --- Control, BEFORE the rotation: the old key's order is accepted while its allowance is live. ---
    pre_nonce = router_nonce(rpc, router, old_acct.address)
    pre_order = _order(old_acct.address, token_in, token_out, old_acct.address, pre_nonce, deadline, amount_in)
    pre_receipt = router_execute_swap(rpc, router, relayer_key, pre_order, _sign_order(domain, pre_order, old_acct.key))
    old_key_accepted_before_rotation = tx_ok(pre_receipt)

    # --- The rotation itself: revoke the old key's allowance. ---
    revoke_receipt = erc20_approve(rpc, token_in, old_acct.key, router, 0)
    if not tx_ok(revoke_receipt):
        raise RuntimeError(f"rotation step (revoke old allowance) failed: {revoke_receipt}")
    allowance_after_rotation = erc20_allowance(rpc, token_in, old_acct.address, router)

    # Re-test 1: old key, now revoked -> must be rejected.
    old_balance_before = erc20_balance_of(rpc, token_in, old_acct.address)
    old_nonce = router_nonce(rpc, router, old_acct.address)
    old_order = _order(old_acct.address, token_in, token_out, old_acct.address, old_nonce, deadline, amount_in)
    old_sig = _sign_order(domain, old_order, old_acct.key)
    old_receipt = router_execute_swap(rpc, router, relayer_key, old_order, old_sig)
    old_key_rejected = not tx_ok(old_receipt)
    old_balance_unchanged = erc20_balance_of(rpc, token_in, old_acct.address) == old_balance_before

    # Re-test 2: new key -> must be accepted.
    new_balance_before = erc20_balance_of(rpc, token_in, new_acct.address)
    new_nonce = router_nonce(rpc, router, new_acct.address)
    new_order = _order(new_acct.address, token_in, token_out, new_acct.address, new_nonce, deadline, amount_in)
    new_sig = _sign_order(domain, new_order, new_acct.key)
    new_receipt = router_execute_swap(rpc, router, relayer_key, new_order, new_sig)
    new_key_accepted = tx_ok(new_receipt)
    new_balance_moved = (new_balance_before - erc20_balance_of(rpc, token_in, new_acct.address)) == amount_in if new_key_accepted else False

    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "router": router,
        "chain_id": chain_id,  # the EIP-712 domain chain id the orders below were signed under
        "old_key_address": old_acct.address,
        "new_key_address": new_acct.address,
        "allowance_before_rotation": str(allowance_before_rotation),
        "allowance_after_rotation": str(allowance_after_rotation),
        "rotation_revoked_old_allowance": allowance_before_rotation > 0 and allowance_after_rotation == 0,
        "old_key_order_accepted_before_rotation": old_key_accepted_before_rotation,
        "old_key_pre_rotation_receipt_status": pre_receipt.get("status"),
        "old_key_order_rejected": old_key_rejected,
        "old_key_balance_unchanged": old_balance_unchanged,
        "old_key_receipt_status": old_receipt.get("status"),
        "new_key_order_accepted": new_key_accepted,
        "new_key_balance_moved": new_balance_moved,
        "new_key_receipt_status": new_receipt.get("status"),
        # Overall pass/fail for the re-test, independent of any single assertion above. The pre-rotation
        # control is part of it: a rejection that was not preceded by an accepted order proves nothing.
        "rotation_retest_passed": (
            allowance_after_rotation == 0 and old_key_accepted_before_rotation and old_key_rejected
            and old_balance_unchanged and new_key_accepted and new_balance_moved
        ),
    }


def run(rpc_url: str, deployments_path: Path, old_private_key, relayer_key: str, runs_root: Path | None = None) -> dict:
    manifest = json.loads(Path(deployments_path).read_text())
    result = rotate_and_retest(rpc_url, manifest, old_private_key, relayer_key=relayer_key)
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-e")
        (out_dir / "rotate_retest.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    import os
    import sys

    from lab.common.environment import REPO_ROOT

    # anvil's PUBLIC dev key #0 (deployer, also used as the stand-in "compromised" key and as
    # the gas-paying relayer here) — never use a real secret with this script.
    pk = os.environ.get("ROTATE_OLD_KEY", "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
    relayer = os.environ.get("ROTATE_RELAYER_KEY", pk)
    rpc_url = os.environ.get("RPC_URL", "http://127.0.0.1:8545")
    deployments = os.environ.get("LAB_DEPLOYMENTS", str(REPO_ROOT / "deployments" / "31337.json"))
    out = run(rpc_url, Path(deployments), pk, relayer, REPO_ROOT / "runs")
    print(json.dumps(out, indent=2))
    sys.exit(0 if out["rotation_retest_passed"] else 1)
