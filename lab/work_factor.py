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
    return Component("W_ECDLP", round(math_log2(work), 2), "group ops",
                     f"n.bit_length={n.bit_length()}, sqrt(n)≈2^{math_log2(work):.1f}")


def math_log2(x: float) -> float:
    return math.log2(x)


def pohlig_hellman(n: int, factors: list[int]) -> Component:
    largest = max(factors) if factors else n
    return Component("W_curve", round(math_log2(max(1, largest ** 0.5)), 2), "group ops",
                     f"largest prime factor={largest}, smooth-order decomposition")


def nonce_reuse() -> Component:
    """Two signatures with the same nonce give d by modular arithmetic; no search."""
    return Component("W_nonce", 0.0, "closed form",
                     "k reused: d = (s1*k - H1) * r^-1 mod n")


def hnp(signatures: int, leaked_bits: int, n_bits: int) -> Component:
    remaining = max(0, n_bits - signatures * leaked_bits)
    return Component("W_nonce", float(remaining), "candidate bits",
                     f"{signatures} signatures × {leaked_bits} leaked bits; lattice dim {signatures + 2}")


def oracle_crt(orders: list[int]) -> Component:
    space = 1
    for r in orders:
        space *= r
    return Component("W_oracle", _bits(space), "candidate space",
                     f"residues mod {orders} → product {space} (≈2^{_bits(space):.1f})")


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
    """Representative parameters for the report. Explicitly model estimates, not measurements."""
    rows = [
        ("A", "Generic ECDLP on toy32", ecdlp_generic(1 << 32), "2^16 group ops"),
        ("B", "Pohlig–Hellman, smooth order", pohlig_hellman(1 << 16, [3, 5, 17, 257]), "largest factor 257"),
        ("C", "ECDSA nonce reuse", nonce_reuse(), "closed form"),
        ("D", "Invalid-curve CRT oracle", oracle_crt([3, 7, 37]), "residues 3·7·37"),
        ("E", "HNP, 60 sigs × 9 bits", hnp(60, 9, 256), "lattice dim 62"),
        ("F", "Timing, 100k traces × 1 bit", timing(100_000, 1, 256), "100k trace budget"),
        ("G", "Verifier non-canonical acceptance", verifier_bypass(), "policy bypass"),
    ]
    return [{"track": t, "scenario": s, **effective([c]), "note": note} for t, s, c, note in rows]


if __name__ == "__main__":
    import json
    print(json.dumps(track_table(), indent=2, ensure_ascii=False))
