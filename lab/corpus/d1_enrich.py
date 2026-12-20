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
    for p in _MR_BASES:  # cùng bộ base với vòng Miller–Rabin bên dưới: không ghim lại danh sách thứ hai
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


# Unsafe TOY teaching curves (Revised §12 D1 / §5). Classification + why it is unsafe only:
# anomalous and supersingular stay ANALYSIS-ONLY (no Smart / MOV implementation here). Every entry
# is checked independently in lab/tests/test_corpus_d1_d6.py (brute-force #E, discriminant, p+1).
TEACHING_CURVES: list[dict] = [
    {"name": "unsafe-smooth20", "category": "smooth", "source": "teaching", "generator": "search+brute-count",
     "p": "935447", "a": "792489", "b": "135848", "Gx": "1", "Gy": "297162", "n": "26000", "h": "36",
     "analysis_only": False,
     "unsafe_reason": "#E = 936000 = 2^6*3^2*5^3*13 is smooth: Pohlig-Hellman splits the ECDLP into "
                      "subproblems of size <= 13, so generic work collapses to ~sqrt(13) per factor."},
    {"name": "unsafe-anomalous13", "category": "anomalous", "source": "teaching", "generator": "search+brute-count",
     "p": "4801", "a": "4067", "b": "1498", "Gx": "3", "Gy": "982", "n": "4801", "h": "1",
     "analysis_only": True,
     "unsafe_reason": "#E(F_p) = p (trace 1): the p-adic lift of Smart's attack maps the ECDLP to an "
                      "addition in F_p, solvable in polynomial time. Classification only; no attack implemented."},
    {"name": "unsafe-singular14", "category": "singular", "source": "teaching", "generator": "construction",
     "p": "10007", "a": "9932", "b": "250", "Gx": "1", "Gy": "265", "n": "1112", "h": "9",
     "analysis_only": True,
     "unsafe_reason": "4a^3+27b^2 = 0 mod p (y^2 = (x-5)^2(x+10)): the curve is a nodal cubic, not an "
                      "elliptic curve; its nonsingular points form a multiplicative-type group "
                      "(order p+1 here, non-split node) where the DLP is a finite-field DLP. Must be rejected."},
    {"name": "unsafe-supersingular14", "category": "supersingular", "source": "teaching", "generator": "construction",
     "p": "10007", "a": "0", "b": "1", "Gx": "1", "Gy": "2641", "n": "834", "h": "12",
     "analysis_only": True,
     "unsafe_reason": "p = 2 mod 3 and y^2 = x^3 + 1 give #E = p + 1 (trace 0, supersingular): embedding "
                      "degree <= 2, so MOV/Frey-Ruck transfers the ECDLP to F_{p^2}. Classification only; "
                      "no pairing attack implemented."},
]


def embedding_degree(p: int, n: int, limit: int = 12) -> int | None:
    """Smallest k <= limit with p^k = 1 (mod n); None when the embedding degree exceeds `limit`."""
    if n < 2:
        return None
    x = 1
    for k in range(1, limit + 1):
        x = x * p % n
        if x == 1:
            return k
    return None


def enrich_curve(entry: dict) -> dict:
    p, a, b = int(entry["p"]), int(entry["a"]), int(entry["b"])
    n, h = int(entry["n"]), int(entry["h"])
    gx, gy = int(entry["Gx"]), int(entry["Gy"])
    factors = factorize(n)
    largest = max(factors) if factors else None
    out = dict(entry)
    out.update({
        "curve_id": entry["name"],
        "category": entry.get("category") or ("toy" if entry["name"].startswith("toy") else "standard"),
        "weierstrass": True,
        "discriminant_ok": discriminant_ok(p, a, b),
        "generator_on_curve": point_on_curve(p, a, b, gx, gy),
        "subgroup_n": str(n),
        "cofactor_h": str(h),
        "#E": str(n * h),
        "n_prime": is_probable_prime(n),
        "largest_prime_factor": str(largest) if largest is not None else None,
        "generic_security_bits": round(n.bit_length() / 2, 1),
        "anomalous": n * h == p,
        "embedding_degree": embedding_degree(p, n) if discriminant_ok(p, a, b) else None,
    })
    if largest is None:
        # factorize() trả [] khi không phân tích được: nêu lý do thay vì để trường null không lời giải thích.
        # Không tới được với các curve đã commit (mọi n đều phân tích được).
        out["largest_prime_factor_null_reason"] = (
            "n <= 1: no prime factor" if n <= 1 else
            "n >= 2**40 and composite: trial division is out of scope")
    return out


def build_d1(path: Path = D1_PATH) -> dict:
    data = json.loads(path.read_text())
    # Teaching entries are authoritative in TEACHING_CURVES: replace (never duplicate) on re-run.
    raw = [e for e in data["curves"] if e.get("source") != "teaching"] + TEACHING_CURVES
    return {**data, "curves": [enrich_curve(e) for e in raw]}


def write_d1(path: Path = D1_PATH, out: Path | None = None) -> Path:
    out = out or path
    out.write_text(json.dumps(build_d1(path), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    print(write_d1(out=args.out))
