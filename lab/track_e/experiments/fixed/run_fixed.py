"""Track E E06: re-test the attack against a FIXED signer that uses deterministic (RFC 6979)
nonces with no MSB bias. The HNP lattice, built on a false bound, does not recover the key. There is no
budget anywhere in this path — `recover_msb` -> `recover_hnp` runs ONE LLL reduction and returns whatever the
lattice gives, with no timer and no early stop — so the negative result is recorded as "no recovery with a
false bound", not as a budget limit. And the second claim is MEASURED, not asserted: patching the nonce only
prevents FUTURE leakage, so the same key is re-signed with the OLD biased generator and the attack is replayed
on those signatures (`old_key_still_exposed` is the outcome of that replay).
"""

import hashlib
import random

from lab.common.curves import load_d1
from lab.common.ec import mul
from lab.common.ecdsa import rfc6979_k
from lab.common.hashing import message_hash
from lab.track_e.hnp import recover_msb


def _msg_hash(c, i: int) -> int:
    return message_hash(f"fixed-msg-{i}".encode(), c.n)


def deterministic_signatures(c, count: int, seed: int):
    """ECDSA with a deterministic, full-entropy nonce k = RFC 6979 HMAC_DRBG(d, H(msg)) (no MSB bias)."""
    d = 1 + random.Random(seed).randrange(1, c.n - 1)
    Q = mul(c, d, c.G)
    sigs = []
    i = 0
    n = c.n
    while len(sigs) < count:
        h = _msg_hash(c, i)
        k = rfc6979_k(d, h, n, hashlib.sha256)
        i += 1
        R = mul(c, k, c.G)
        r = R[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if r and s:
            sigs.append((h, r, s))
    return d, Q, sigs


def biased_signatures_for_key(c, d: int, count: int, zero_msb_bits: int, seed: int):
    """`count` signatures of the GIVEN key d whose nonces have their top `zero_msb_bits` bits zero.

    This is the leak that already happened before the signer was patched: the same key, the old (biased) nonce
    generator. Returns (Q, sigs) so the caller can replay the attack on exactly those signatures.
    """
    rng = random.Random(seed)
    n = c.n
    Q = mul(c, d, c.G)
    bound = 1 << (n.bit_length() - zero_msb_bits) if zero_msb_bits > 0 else n
    sigs = []
    i = 0
    while len(sigs) < count:
        h = message_hash(f"leaked-msg-{seed}-{i}".encode(), n)
        i += 1
        k = rng.randrange(1, bound)
        R = mul(c, k, c.G)
        if R is None:
            continue
        r = R[0] % n
        s = pow(k, -1, n) * (h + r * d) % n
        if r and s:
            sigs.append((h, r, s))
    return Q, sigs


def retest(count: int, zero_msb_bits: int, curve: str = "toy32", seed: int = 1) -> dict:
    """Replay the MSB-bias attack on a patched (RFC 6979) signer, then on the SAME key's old biased signatures.

    No budget parameter: nothing in this path measures time or stops early, so a "within budget" claim would
    describe a limit that does not exist. `old_key_still_exposed` is the result of the second replay.
    """
    c = load_d1()[curve]
    d, Q, sigs = deterministic_signatures(c, count, seed)
    found, meta = recover_msb(c, Q, sigs, zero_msb_bits=zero_msb_bits)
    recovered = found == d
    Q_old, old_sigs = biased_signatures_for_key(c, d, count, zero_msb_bits, seed)
    found_old, _meta_old = recover_msb(c, Q_old, old_sigs, zero_msb_bits=zero_msb_bits)
    return {
        "outcome": "recovered" if recovered else "not_recovered",
        "note": "recovered" if recovered else "no_recovery_with_false_bound",
        "old_key_still_exposed": found_old == d,
        "lattice_dim": meta["lattice_dim"],
    }
