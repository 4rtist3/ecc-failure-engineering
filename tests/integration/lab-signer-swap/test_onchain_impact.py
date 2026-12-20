"""Task 12 — Track E on-chain IMPACT + key-rotation re-test (Proposal §7.5/7.10).

Task 8 (test_recovered_key_signs_order.py) proved the crypto-level fact: a key recovered via
the HNP lattice attack produces signatures the Router's strict verifier accepts. That test is
explicitly "on_chain_execution=integration_incomplete" — it never touches a chain.

This file closes that gap: it submits the recovered-key-signed order to a REAL SwapRouter on a
real (local lab) anvil chain and asserts token balances actually move — the IMPACT evidence,
not just a verifier-would-accept claim. It then demonstrates the matching defence: rotating the
lab key revokes the old key's ERC20 allowance (the Router's only on-chain authorization
mechanism — it has no separate signer registry, see contracts/src/SwapRouter.sol `_validate`,
which checks only `ECDSA.recover(digest) == o.owner` plus `safeTransferFrom` for funds), so an
order signed with the OLD key is rejected even though the signature itself is still "valid".

The rotation half is NOT re-implemented here: it calls the shipped module
`lab.track_e.experiments.rotate_retest.rotate_and_retest` — the code that writes the rotation
evidence — and asserts on the evidence dict it returns; the impact half reuses that module's
order/signing/funding helpers. One implementation, no copy that can drift.

Both tests are SLOW and need the live chain (`lab_chain` fixture in conftest.py); they SKIP with
a precise reason if no anvil/forge/cast toolchain is available to self-bootstrap one.
"""

import pytest
from eth_account import Account

from lab.common.chain_rpc import erc20_balance_of, router_execute_swap, router_nonce, tx_ok
from lab.common.curves import load_d1
from lab.track_e.experiments.rotate_retest import (
    _domain,
    _fund_and_approve,
    _order,
    _sign_order,
    rotate_and_retest,
)
from lab.track_e.hnp import biased_signatures, recover_msb

# anvil's well-known PUBLIC dev key (the same one scripts/chain/{reset,smoke}.sh use).
PK_RELAYER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
AMOUNT_IN = 10**18  # 1 LBA (tokenA has 18 decimals)


@pytest.mark.slow
def test_recovered_key_signs_order_balance_changes(lab_chain):
    """LIVE: the attacker's recovered key signs a SwapOrder as the victim, a relayer submits it to
    the real Router, and the victim's/attacker's on-chain token balances actually change."""
    rpc, manifest = lab_chain["rpc"], lab_chain["manifest"]
    router, token_a, token_b = manifest["router"], manifest["tokenA"]["address"], manifest["tokenB"]["address"]
    # Real Track E recovery, done IN this test (small/fast config shared with Task 8's test: 60 sigs,
    # 8 zero MSB bits). The recovered key is this test's own account; no state is shared across tests.
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, count=60, zero_msb_bits=8, seed=2026)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found == d  # independent check: the attack actually recovered the real key
    victim = Account.from_key(found.to_bytes(32, "big"))
    attacker = Account.create().address  # fresh recipient per run: any balance increase is unambiguous

    _fund_and_approve(rpc, manifest, token_a, victim, PK_RELAYER)

    victim_in_before = erc20_balance_of(rpc, token_a, victim.address)
    attacker_out_before = erc20_balance_of(rpc, token_b, attacker)
    assert attacker_out_before == 0  # a fresh address, so any increase below is unambiguous

    nonce = router_nonce(rpc, router, victim.address)
    deadline = rpc.block_timestamp() + 600
    # The EIP-712 domain carries the chain id the Router actually runs on (rotate_retest checks the
    # deployments manifest against it before signing anything).
    order = _order(victim.address, token_a, token_b, attacker, nonce, deadline, AMOUNT_IN)
    sig = _sign_order(_domain(router, rpc.chain_id()), order, victim.key)

    receipt = router_execute_swap(rpc, router, PK_RELAYER, order, sig)
    assert tx_ok(receipt), f"executeSwap reverted: {receipt}"

    victim_in_after = erc20_balance_of(rpc, token_a, victim.address)
    attacker_out_after = erc20_balance_of(rpc, token_b, attacker)
    # Impact: the victim's tokenA balance dropped by exactly amountIn, and the attacker-chosen
    # recipient, previously empty, now holds the swapped-out tokenB — funds moved on-chain.
    assert victim_in_before - victim_in_after == AMOUNT_IN
    assert attacker_out_after > attacker_out_before


@pytest.mark.slow
def test_rotated_key_revokes_old_allowance(lab_chain):
    """LIVE: rotating the lab signer key revokes the OLD key's ERC20 allowance (the Router's only
    on-chain authorization — it has no separate signer registry). An order signed with the old
    key is then rejected on-chain even though the ECDSA signature itself still recovers correctly;
    the same order format signed with the NEW key succeeds.

    The flow IS `rotate_retest.rotate_and_retest` (it funds both fresh accounts itself), so this
    test exercises the shipped evidence writer instead of a copy of it."""
    rpc, manifest = lab_chain["rpc"], lab_chain["manifest"]
    # Fresh, independently funded accounts: this test never depends on any other test's chain state.
    old_key_acct = Account.create()  # stand-in for the compromised key being rotated away from
    new_key_acct = Account.create()  # the freshly rotated-to key

    ev = rotate_and_retest(rpc.url, manifest, old_key_acct.key, relayer_key=PK_RELAYER,
                           new_private_key=new_key_acct.key)

    # --- Rotate: the OLD key's allowance went from live to zero. ---
    assert int(ev["allowance_before_rotation"]) > 0
    assert ev["allowance_after_rotation"] == "0"
    assert ev["rotation_revoked_old_allowance"] is True
    # --- Control, BEFORE the revoke: the old key's order was accepted, so the rejection below is
    # caused by the revoke and by nothing else. ---
    assert ev["old_key_order_accepted_before_rotation"] is True
    # --- OLD key: the signature is still cryptographically valid, but the Router's transferFrom now
    # has no allowance to pull from -> the transaction is rejected on-chain and no funds move. ---
    assert ev["old_key_order_rejected"] is True
    assert ev["old_key_balance_unchanged"] is True
    # --- NEW key: full allowance, order accepted and balances move. ---
    assert ev["new_key_order_accepted"] is True
    assert ev["new_key_balance_moved"] is True
    assert ev["rotation_retest_passed"] is True
