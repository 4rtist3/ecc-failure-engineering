"""Independent quote vectors for ConstantProductPool (ADR 0005), written without the contract code.

Usage: uv run python -m lab.tools.gen_pool_vectors
"""

import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "packages" / "crypto-vectors" / "pool-quotes.json"
FEE_NUM, FEE_DEN = 3, 1000
U112 = 2**112 - 1


def quote_exact_input(amount_in: int, reserve_in: int, reserve_out: int) -> int:
    if amount_in <= 0:
        raise ValueError("amount_in must be > 0")
    if reserve_in <= 0 or reserve_out <= 0:
        raise ValueError("empty reserves")
    with_fee = amount_in * (FEE_DEN - FEE_NUM)
    out = with_fee * reserve_out // (reserve_in * FEE_DEN + with_fee)
    if out == 0:
        raise ValueError("zero output")
    return out


CASES = [
    ("balanced_18_18", 10**18, 10**24, 10**24),
    ("balanced_small", 1000, 10**6, 10**6),
    ("decimals_18_to_6", 10**18, 10**24, 2 * 10**12),
    ("decimals_6_to_18", 10**6, 2 * 10**12, 10**24),
    ("one_wei", 1, 10**6, 10**12),
    ("amount_2_111", 2**111, 2**111, 2**111),
    ("reserve_near_uint112", 10**30, U112 - 10**30, U112),
    ("large_swap_half_pool", 5 * 10**23, 10**24, 10**24),
    ("tiny_vs_huge_reserve", 3, 10**6, 10**30),
    ("odd_values", 123456789, 987654321987, 1234567),
    ("price_skew", 10**18, 10**18, 10**27),
    ("almost_drain", 10**30, 10**18, 10**18),
    ("zero_output_reverts", 1, 10**18, 1),
    ("small_into_deep_pool_reverts", 1, 10**24, 10**6),
]


def main() -> None:
    cases = []
    for cid, a, ri, ro in CASES:
        try:
            out, expect = str(quote_exact_input(a, ri, ro)), "ok"
        except ValueError:
            out, expect = None, "revert"
        cases.append({"id": cid, "amountIn": str(a), "reserveIn": str(ri), "reserveOut": str(ro),
                      "amountOut": out, "expect": expect})
    data = {"description": "Independent ConstantProductPool exact-input quotes (ADR 0005), integers as decimal strings.",
            "fee": {"num": FEE_NUM, "den": FEE_DEN}, "cases": cases}
    OUT.write_text(json.dumps(data, indent=2) + "\n")
    print(f"wrote {len(cases)} cases to {OUT}")


if __name__ == "__main__":
    main()
