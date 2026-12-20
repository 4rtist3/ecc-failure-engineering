"""Generate prime-order toy curves for D1 and write data/public-corpus/D1/curves.json.

Order of G is found by baby-step giant-step over the Hasse interval; when that order m is
prime and m > 4*sqrt(p), it is the unique multiple of ord(G) in the interval, so #E = m, h = 1.
For p < 2**20 the result is cross-checked with brute-force counting.

Usage: uv run python -m lab.tools.gen_toy_curves --bits 16,20,24,28,32 --seed 2026
"""

import argparse
import json
import random
from math import isqrt

from lab.common.curves import D1_PATH, count_points
from lab.common.ec import Curve, add, is_on_curve, mul, neg
from lab.common.numtheory import is_probable_prime

STANDARD = [
    {
        "name": "P-256", "source": "SEC 2 v2 / FIPS 186-5",
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "a": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        "Gx": 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        "Gy": 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        "n": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, "h": 1,
    },
    {
        "name": "secp256k1", "source": "SEC 2 v2",
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F, "a": 0, "b": 7,
        "Gx": 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        "Gy": 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141, "h": 1,
    },
    {
        "name": "P-521", "source": "SEC 2 v2 / FIPS 186-5",
        "p": 2**521 - 1, "a": 2**521 - 4,
        "b": 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        "Gx": 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        "Gy": 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        "n": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409, "h": 1,
    },
]


def _sqrt_mod(n: int, p: int) -> int | None:
    n %= p
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    # Tonelli-Shanks
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(n, q, p), pow(n, (q + 1) // 2, p)
    while t != 1:
        i, t2 = 0, t
        while t2 != 1:
            t2 = t2 * t2 % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c, t, r = i, b * b % p, t * b * b % p, r * b % p
    return r


def _order_in_hasse(c: Curve, G) -> list[int]:
    """All m in the Hasse interval with m*G = O (BSGS)."""
    lo = c.p + 1 - 2 * isqrt(c.p) - 2
    hi = c.p + 1 + 2 * isqrt(c.p) + 2
    width = hi - lo + 1
    m = isqrt(width) + 1
    baby = {}
    P = None
    for j in range(m):
        baby.setdefault(P, []).append(j)
        P = add(c, P, G)
    step = neg(c, mul(c, m, G))
    Q = mul(c, lo, G)  # want lo + i*m + j with (lo + i*m)G + jG = O, i.e. jG = -(lo + i*m)G
    found = []
    for i in range(m + 1):
        target = neg(c, Q)
        for j in baby.get(target, []):
            cand = lo + i * m + j
            if lo <= cand <= hi:
                found.append(cand)
        Q = add(c, Q, neg(c, step))
    return sorted(set(found))


def find_prime_order_curve(bits: int, rng: random.Random) -> dict:
    while True:
        p = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if not is_probable_prime(p):
            continue
        a, b = rng.randrange(p), rng.randrange(p)
        if (4 * a**3 + 27 * b * b) % p == 0:
            continue
        x = rng.randrange(p)
        y = _sqrt_mod(x**3 + a * x + b, p)
        if y is None:
            continue
        probe = Curve("probe", p, a, b, (x, y), 0, 0)
        if not is_on_curve(probe, (x, y)):  # a silent assert would vanish under `python -O`
            raise RuntimeError("probe point is not on its own curve — generator bug")
        multiples = _order_in_hasse(probe, (x, y))
        if len(multiples) != 1 or not is_probable_prime(multiples[0]) or multiples[0] <= 4 * isqrt(p):
            continue
        n = multiples[0]
        generator = "bsgs-hasse"
        if p < 2**20:
            if count_points(p, a, b) != n:
                raise RuntimeError("brute-force #E disagrees with the Hasse search — generator bug")
            generator = "bsgs-hasse+brute"  # the brute-force count agreed: the label says the order was cross-checked
        return {"name": f"toy{bits}", "source": "generated", "generator": generator,
                "p": p, "a": a, "b": b, "Gx": x, "Gy": y, "n": n, "h": 1}


def build_toy_curves(bits: list[int], seed: int) -> dict:
    """The payload `main` writes: the generated toy curves plus the standard ones, integers as strings.

    Step 1 of the two-step D1 regeneration (`lab.corpus.d1_enrich` is step 2 and adds the teaching curves
    and every derived field). Kept separate from `main` so a test can run the documented pipeline without
    touching the tracked corpus file.
    """
    rng = random.Random(seed)
    curves = [find_prime_order_curve(b, rng) for b in bits]
    entries = [{k: (str(v) if isinstance(v, int) else v) for k, v in e.items()} for e in curves + STANDARD]
    return {"description": "D1: curve parameters (toy and standard). Integers are decimal strings.",
            "seed": seed, "curves": entries}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", default="16,20,24,28,32")
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()
    out = build_toy_curves([int(b.strip()) for b in args.bits.split(",")], args.seed)
    D1_PATH.parent.mkdir(parents=True, exist_ok=True)
    D1_PATH.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {len(out['curves'])} curves to {D1_PATH}")


if __name__ == "__main__":
    main()
