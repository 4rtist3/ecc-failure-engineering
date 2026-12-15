"""D1 enrichment — add the Revised-spec minimum fields to the curve corpus.

Spec (Topic 14 Revised, §12 D1): curve_id, p, a, b, discriminant_ok, #E, subgroup_n,
cofactor_h, largest_prime_factor, category. We derive what is mathematically determined by the
committed parameters and never invent a measurement. `#E` is `subgroup_n * cofactor_h` (the
generator's subgroup order times the curve cofactor); for the toy curves h = 1 so #E = n.
"""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
D1_PATH = ROOT / "data" / "public-corpus" / "D1" / "curves.json"

_MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n: int) -> bool:
    """Miller–Rabin. Deterministic for n < 3.3e24 with these bases; probable above."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in _MR_BASES:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def factorize(n: int) -> list[int]:
    """Trial division for toy-sized n; returns [n] when n is (probable) prime, [] if unknown."""
    if n <= 1:
        return []
    if n < 1 << 40:
        factors, m, d = [], n, 2
        while d * d <= m:
            while m % d == 0:
                factors.append(d)
                m //= d
            d += 1 if d == 2 else 2
        if m > 1:
            factors.append(m)
        return factors
    return [n] if is_probable_prime(n) else []


def discriminant_ok(p: int, a: int, b: int) -> bool:
    return (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p != 0


def point_on_curve(p: int, a: int, b: int, x: int, y: int) -> bool:
    return (y * y - (x * x * x + a * x + b)) % p == 0


def enrich_curve(entry: dict) -> dict:
    p, a, b = int(entry["p"]), int(entry["a"]), int(entry["b"])
    n, h = int(entry["n"]), int(entry["h"])
    gx, gy = int(entry["Gx"]), int(entry["Gy"])
    factors = factorize(n)
    largest = max(factors) if factors else None
    out = dict(entry)
    out.update({
        "curve_id": entry["name"],
        "category": "toy" if entry["name"].startswith("toy") else "standard",
        "weierstrass": True,
        "discriminant_ok": discriminant_ok(p, a, b),
        "generator_on_curve": point_on_curve(p, a, b, gx, gy),
        "subgroup_n": str(n),
        "cofactor_h": str(h),
        "#E": str(n * h),
        "n_prime": is_probable_prime(n),
        "largest_prime_factor": str(largest) if largest is not None else None,
        "generic_security_bits": round(n.bit_length() / 2, 1),
    })
    return out


def build_d1(path: Path = D1_PATH) -> dict:
    data = json.loads(path.read_text())
    return {**data, "curves": [enrich_curve(e) for e in data["curves"]]}


def write_d1(path: Path = D1_PATH, out: Path | None = None) -> Path:
    out = out or path
    out.write_text(json.dumps(build_d1(path), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    print(write_d1(out=args.out))
