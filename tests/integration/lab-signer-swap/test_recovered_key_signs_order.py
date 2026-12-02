"""Task 8 — E07: a recovered secp256k1 key grants signing authority over the owner's swaps.

Crypto-level proof (slow: full secp256k1 HNP recovery). The on-chain execution + balance change
is M4 integration (depends on U07/DApp) — labelled integration-incomplete here.
"""

import pytest
from eth_account import Account

from lab.common.curves import load_d1
from lab.common.eip712 import recover_strict, swap_order_digest
from lab.track_e.hnp import biased_signatures, recover_msb

INTEGRATION_STATUS = "crypto_verified; on_chain_execution=integration_incomplete(M4/U07)"

_DOMAIN = {"name": "ECCLabSwapRouter", "version": "1", "chainId": "31337",
           "verifyingContract": "0x5FbDB2315678afecb367f032d93F642f64180aa3"}


@pytest.mark.slow
def test_recovered_secp256k1_key_signs_holdout_order():
    c = load_d1()["secp256k1"]
    d, Q, sigs = biased_signatures(c, count=60, zero_msb_bits=8, seed=2026)
    found, _ = recover_msb(c, Q, sigs, zero_msb_bits=8)
    assert found == d  # genuinely recovered via HNP, same curve as the wallet

    acct = Account.from_key(found.to_bytes(32, "big"))
    # A holdout order the attacker signs as the owner, redirecting to a different lab recipient.
    order = {
        "owner": acct.address,
        "tokenIn": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
        "tokenOut": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
        "amountIn": "1000000000000000000",
        "minAmountOut": "1",
        "recipient": "0x000000000000000000000000000000000000dEaD",  # attacker-chosen lab recipient
        "nonce": "0",
        "deadline": "9999999999",
    }
    digest = swap_order_digest(_DOMAIN, order)
    signed = Account.unsafe_sign_hash(digest, acct.key)
    sig_hex = signed.signature.hex()
    # The Router's strict verifier recovers the owner from this signature → it would be accepted.
    assert recover_strict(digest, sig_hex) == acct.address
