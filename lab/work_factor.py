"""Effective Work Factor (W_eff) model — the central quantity of Topic 14.

W_eff = min{ W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier }

Every component is expressed as a **search-space bit-length** (or 0 for an algebraic/verifier
bypass, where no key search is needed). Values here are model estimates from representative
parameters, clearly labelled `model`; measured values live in `runs/` and are never replaced by
these estimates.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class Component:
    name: str
    bits: float
    unit: str
    detail: str


def _bits(value: int) -> float:
    return float(max(0, value).bit_length()) if value > 0 else 0.0


def ecdlp_generic(n: int) -> Component:
    """Pollard rho / BSGS: ~sqrt(n) group operations."""
    work = max(1, n ** 0.5)
    return Component("W_ECDLP", round(math.log2(work), 2), "group ops",
                     f"n.bit_length={n.bit_length()}, sqrt(n)≈2^{math.log2(work):.1f}")


def pohlig_hellman(n: int, factors: list[int]) -> Component:
    largest = max(factors) if factors else n
    return Component("W_curve", round(math.log2(max(1, largest ** 0.5)), 2), "group ops",
                     f"largest prime factor={largest}, smooth-order decomposition")


def nonce_reuse() -> Component:
    """Two signatures with the same nonce give d by modular arithmetic; no search."""
    return Component("W_nonce", 0.0, "closed form",
                     "k reused: d = (s1*k - H1) * r^-1 mod n")


def hnp(signatures: int, leaked_bits: int, n_bits: int) -> Component:
    remaining = max(0, n_bits - signatures * leaked_bits)
    return Component("W_nonce", float(remaining), "candidate bits",
                     f"{signatures} signatures × {leaked_bits} leaked bits; lattice dim {signatures + 2}")


def oracle_crt(orders: list[int], n: int) -> Component:
    """Remaining search space once the oracle has pinned `d mod r` for every `r` in `orders`.

    CRT pins down `product(orders)` residues, so what is LEFT to search is `n / product`; a product that
    already exceeds the group order leaves nothing (closed form, exactly like nonce reuse). Reporting the
    product itself would invert the metric — a bigger product would read as MORE work — and would
    contradict the model definition ("bit-length of the remaining search space").
    """
    space = 1
    for r in orders:
        space *= r
    if n < 2 or space < 2:
        raise ValueError("oracle_crt needs a group order and a residue product above 1")
    remaining = max(0.0, math.log2(n) - math.log2(space))
    return Component("W_oracle", round(remaining, 2), "candidate bits",
                     f"residues mod {orders} → product {space} (≈2^{math.log2(space):.1f}) of n={n} "
                     f"(≈2^{math.log2(n):.1f})")


def timing(traces: int, leaked_bits: int, n_bits: int) -> Component:
    remaining = max(0, n_bits - traces * leaked_bits)
    return Component("W_side-channel", float(remaining), "candidate bits",
                     f"{traces} traces × {leaked_bits} bit(s); statistical detection first")


def verifier_bypass() -> Component:
    return Component("W_verifier", 0.0, "construct accepted object",
                     "non-canonical/malleable signature accepted; no private-key search")


def effective(components: list[Component]) -> dict:
    chosen = min(components, key=lambda c: c.bits)
    return {
        "W_eff_bits": chosen.bits,
        "limiting_component": chosen.name,
        "unit": chosen.unit,
        "detail": chosen.detail,
        "components": [asdict(c) for c in components],
        "model": "min over components; representative parameters, not a measurement",
    }


def track_table() -> list[dict]:
    """Representative parameters for the report. Explicitly model estimates, not measurements.

    `measured` is the lab counterpart of each row, so the report never shows a model number next to a
    claim about the experiments without saying how the two differ (rows B, D, E and F do differ).
    """
    rows = [
        ("A", "Generic ECDLP on toy32", ecdlp_generic(1 << 32), "2^16 group ops",
         "20 trial/ô trên toy16/20/24; `docs/experiments/baseline-a.md` tự ghi 20 trial chưa đủ để công bố CI"),
        ("B", "Pohlig–Hellman, smooth order", pohlig_hellman(1 << 16, [3, 5, 17, 257]), "largest factor 257",
         "bậc thật 65 296 = 2⁴·7·11·53 (nhân tử lớn nhất 53, không phải 257) ⇒ Pohlig–Hellman khôi phục trọn khoá"),
        ("C", "ECDSA nonce reuse", nonce_reuse(), "closed form",
         "đối chứng dương trong D3 (`nonce_reuse`) ⇒ khôi phục bằng công thức đóng, evaluator xác minh"),
        ("D", "Invalid-curve CRT oracle", oracle_crt([3, 7, 37], 65_357), "residues 3·7·37 of n=65 357",
         "5 bậc 3·7·11·37·53 (tích 452 991 > n) ⇒ khôi phục trọn khoá sau 111 truy vấn; nhánh P-256 thật phủ 2^84,118/256 bit ⇒ `d = null`"),
        ("E", "HNP, 60 sigs × 9 bits", hnp(60, 9, 521), "lattice dim 62, P-521",
         "P-521, 9 bit: 0/10 ở N ≤ 64, 1/10 ở N = 68, 10/10 ở N ≥ 76 ⇒ mô hình là cận dưới thông tin, lattice cần nhiều chữ ký hơn"),
        ("F", "Timing, 100k traces × 1 bit", timing(100_000, 1, 256), "100k trace budget",
         "chỉ ở mức phát hiện (vòng lặp `evidence/track-f/20261219T033133Z`: 2000 vs 3960 ns; đợt đo bằng chứng "
         "`evidence/track-f/20261219T034715Z`: 1960 vs 3960 ns; 200 vết mỗi lớp, probe tổng hợp) ⇒ chưa trích "
         "xuất khoá; phép đo ~300 ns trên x86_64 chưa có"),
        ("G", "Verifier non-canonical acceptance", verifier_bypass(), "policy bypass",
         "6 fixture lớp gốc + 28 dòng ma trận D5; bản vá chặn 100% fixture không chuẩn, `regressions = []`"),
    ]
    return [{"track": t, "scenario": s, **effective([c]), "note": note, "measured": measured}
            for t, s, c, note, measured in rows]


if __name__ == "__main__":
    import json
    print(json.dumps(track_table(), indent=2, ensure_ascii=False))
