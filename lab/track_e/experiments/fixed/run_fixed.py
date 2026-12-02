"""Track E E06: re-test the attack against a FIXED signer that uses deterministic (RFC6979-style)
nonces with no MSB bias. The HNP lattice, built on a false bound, does not recover the key within
budget. This is recorded as a budget limit, NOT as 'the key was saved': patching the nonce only
prevents FUTURE leakage — a key already exposed by biased signatures stays compromised.
"""

import hashlib
import hmac

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.track_e.hnp import recover_msb


def _msg_hash(c, i: int) -> int:
    e = int.from_bytes(hashlib.sha256(f"fixed-msg-{i}".encode()).digest(), "big")
    return e >> max(0, 256 - c.n.bit_length())


def deterministic_signatures(c, count: int, seed: int):
    """ECDSA with a deterministic, full-entropy nonce k = HMAC(d, msg) mod n (no MSB bias)."""
    import random

    d = 1 + random.Random(seed).randrange(1, c.n - 1)
    Q = mul(c, d, c.G)
    dk = str(d).encode()
    sigs = []
    i = 0
    n = c.n
    while len(sigs) < count:
        h = _msg_hash(c, i)
        k = int.from_bytes(hmac.new(dk, f"{h}-{i}".encode(), hashlib.sha256).digest(), "big") % n
        i += 1
        if k == 0:
            continue
        R = mul(c, k, c.G)
        r = R[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if r and s:
            sigs.append((h, r, s))
    return d, Q, sigs


def retest(count: int, zero_msb_bits: int, budget: float, curve: str = "toy32", seed: int = 1) -> dict:
    c = load_d1()[curve]
    d, Q, sigs = deterministic_signatures(c, count, seed)
    found, meta = recover_msb(c, Q, sigs, zero_msb_bits=zero_msb_bits)
    recovered = found == d
    return {
        "outcome": "recovered" if recovered else "not_recovered",
        "note": "recovered" if recovered else "no_recovery_in_budget",
        "old_key_still_exposed": True,
        "lattice_dim": meta["lattice_dim"],
    }
