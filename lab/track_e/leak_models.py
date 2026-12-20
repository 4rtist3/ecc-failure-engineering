"""Track E+ — ECDSA nonce leak models solved by the general HNP lattice.

All three reduce to a known-window of the nonce: the unknown middle of width W = bitlen(n) −
high_bits − low_bits is the hidden value, and the known high value V and low value u become a
per-signature offset. MSB-known is the window with low_bits=0; LSB-known is high_bits=0.

  k_i = V_i·2^(nb−high) + mid_i·2^low + u_i,  0 <= mid_i < 2^W
  mid_i = inv(2^low)·(a_i − V_i·2^(nb−high) − u_i) + inv(2^low)·t_i·d   (mod n)

Nonces are generated plain-Python so the leaked bits are exactly the recorded values. Recovery
goes through recover_hnp (recentered) and is verified on the curve (dG == Q).
"""

import random

from lab.common.ec import Curve, mul
from lab.common.hashing import message_hash
from lab.track_e.lattice import recover_hnp


def _sign_known(c: Curve, count: int, high_bits: int, low_bits: int, seed: int):
    """Sign `count` messages; record the true high/low bit values of each nonce."""
    n = c.n
    nb = n.bit_length()
    rng = random.Random(seed)
    d = rng.randrange(1, n)
    Q = mul(c, d, c.G)
    sigs, highs, lows = [], [], []
    i = 0
    while len(sigs) < count:
        k = rng.randrange(1, n)
        i += 1
        R = mul(c, k, c.G)
        if R is None:
            continue
        r = R[0] % n
        h = message_hash(f"km-{seed}-{i}".encode(), n)
        s = pow(k, -1, n) * (h + r * d) % n
        if not (r and s):
            continue
        sigs.append((h, r, s))
        highs.append(k >> (nb - high_bits) if high_bits > 0 else 0)
        lows.append(k & ((1 << low_bits) - 1) if low_bits > 0 else 0)
    return d, Q, sigs, highs, lows


def hnp_from_window(c: Curve, sigs, high_vals, high_bits, low_vals, low_bits):
    """Transform window-leaked signatures into (t, a, B) for recover_hnp."""
    n = c.n
    nb = n.bit_length()
    W = nb - high_bits - low_bits
    if W <= 0:
        # An empty or inverted hidden window has no bound to build a lattice from (1 << W with W < 0 is a
        # bare "negative shift count"); say what is wrong instead.
        raise ValueError(f"leak window leaves no hidden nonce bits: high_bits + low_bits = "
                         f"{high_bits + low_bits} >= bitlen(n) = {nb}")
    B = 1 << W
    inv_low = pow(1 << low_bits, -1, n) if low_bits > 0 else 1
    t, a = [], []
    for (h, r, s), V, u in zip(sigs, high_vals, low_vals):
        ti = r * pow(s, -1, n) % n
        ai = h * pow(s, -1, n) % n
        off = ((V << (nb - high_bits)) if high_bits > 0 else 0) + u
        t.append(inv_low * ti % n)
        a.append(inv_low * ((ai - off) % n) % n)
    return t, a, B


def recover_window(c, Q, sigs, high_vals, high_bits, low_vals, low_bits, **kw):
    t, a, B = hnp_from_window(c, sigs, high_vals, high_bits, low_vals, low_bits)
    return recover_hnp(c, Q, t, a, B, **kw)


# ---- MSB-known (low_bits = 0) ----
def sign_msb_known(c: Curve, count: int, known_bits: int, seed: int):
    d, Q, sigs, highs, _lows = _sign_known(c, count, high_bits=known_bits, low_bits=0, seed=seed)
    return d, Q, sigs, {"known_vals": highs, "known_bits": known_bits}


def recover_msb_known(c, Q, sigs, known_vals, known_bits, **kw):
    return recover_window(c, Q, sigs, known_vals, known_bits, [0] * len(sigs), 0, **kw)


# ---- LSB-known (high_bits = 0) ----
def sign_lsb_known(c: Curve, count: int, known_bits: int, seed: int):
    d, Q, sigs, _highs, lows = _sign_known(c, count, high_bits=0, low_bits=known_bits, seed=seed)
    return d, Q, sigs, {"known_vals": lows, "known_bits": known_bits}


def recover_lsb_known(c, Q, sigs, known_vals, known_bits, **kw):
    return recover_window(c, Q, sigs, [0] * len(sigs), 0, known_vals, known_bits, **kw)


# ---- window (both) ----
def sign_window(c: Curve, count: int, high_bits: int, low_bits: int, seed: int):
    d, Q, sigs, highs, lows = _sign_known(c, count, high_bits=high_bits, low_bits=low_bits, seed=seed)
    return d, Q, sigs, {"high_vals": highs, "high_bits": high_bits, "low_vals": lows, "low_bits": low_bits}
