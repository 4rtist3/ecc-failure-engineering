import json
from pathlib import Path

import pytest

from lab.common.eip712 import recover_strict, swap_order_digest

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "packages" / "crypto-vectors" / "eip712-swap-order.json").read_text()
)


def test_case_count():
    assert len(VECTORS["cases"]) == 5


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["id"])
def test_vector(case):
    digest = swap_order_digest(VECTORS["domain"], case["order"])
    assert "0x" + digest.hex() == case["digest"]
    if case["expect"] == "valid":
        assert recover_strict(digest, case["signature"]) == case["signer"]
    elif case["expect"] == "reject_high_s":
        with pytest.raises(ValueError, match="high-s"):
            recover_strict(digest, case["signature"])
    elif case["expect"] == "signer_mismatch":
        assert recover_strict(digest, case["signature"]) != case["signer"]
    else:
        pytest.fail(f"unknown expect {case['expect']}")
