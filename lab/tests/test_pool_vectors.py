import json
from fractions import Fraction
from math import floor
from pathlib import Path

import pytest

from lab.tools.gen_pool_vectors import quote_exact_input

VECTORS = Path(__file__).resolve().parents[2] / "packages" / "crypto-vectors" / "pool-quotes.json"


def test_known_value():
    # 1000*997*1e6 / (1e6*1000 + 1000*997) = 996.006... -> 996
    assert quote_exact_input(1000, 10**6, 10**6) == 996


@pytest.mark.parametrize("a,ri,ro", [(7, 10**3, 10**6), (12345, 10**18, 7 * 10**18), (10**20, 3 * 10**21, 5 * 10**9)])
def test_rounds_down(a, ri, ro):
    exact = Fraction(a * 997 * ro, ri * 1000 + a * 997)
    assert quote_exact_input(a, ri, ro) == floor(exact)


def test_zero_output_raises():
    with pytest.raises(ValueError):
        quote_exact_input(1, 10**18, 1)


@pytest.mark.parametrize("args", [(0, 10, 10), (5, 0, 10), (5, 10, 0)])
def test_invalid_inputs_raise(args):
    with pytest.raises(ValueError):
        quote_exact_input(*args)


def test_vectors_file_matches():
    data = json.loads(VECTORS.read_text())
    assert data["fee"] == {"num": 3, "den": 1000}
    cases = data["cases"]
    assert len(cases) >= 12
    ids = {c["id"] for c in cases}
    assert {"balanced_18_18", "decimals_18_to_6", "decimals_6_to_18", "one_wei", "amount_2_111",
            "reserve_near_uint112", "zero_output_reverts"} <= ids
    for c in cases:
        args = int(c["amountIn"]), int(c["reserveIn"]), int(c["reserveOut"])
        if c["expect"] == "ok":
            assert quote_exact_input(*args) == int(c["amountOut"]), c["id"]
        else:
            assert c["expect"] == "revert" and c["amountOut"] is None
            with pytest.raises(ValueError):
                quote_exact_input(*args)
