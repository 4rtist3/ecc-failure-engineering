"""Task 10 — Track G verifier adapters and acceptance matrix."""

from lab.track_g.adapters import ed25519_na, lax_evm, run_adapter, strict_evm
from lab.track_g.evaluator.acceptance import matrix
from lab.track_g.mutations.gen_mutations import generate


def _one(cls):
    return next(f for f in generate() if f["class"] == cls)


def test_strict_rejects_high_s_lax_accepts():
    m = _one("malleable")
    assert strict_evm(m) == "reject"
    assert lax_evm(m) == "accept"


def test_valid_accepted_by_both():
    v = _one("valid")
    assert strict_evm(v) == "accept"
    assert lax_evm(v) == "accept"


def test_range_and_field_rejected_by_strict():
    assert strict_evm(_one("range")) == "reject"
    assert strict_evm(_one("field")) == "reject"
    assert strict_evm(_one("encoding")) == "reject"
    assert strict_evm(_one("length")) == "reject"


def test_crash_maps_to_error_not_reject():
    def boom(_):
        raise RuntimeError("x")

    assert run_adapter(boom, {}) == "error"


def test_ed25519_is_n_a_for_secp256k1_input():
    assert ed25519_na(_one("valid")) == "n_a"


def test_matrix_has_four_verdict_vocabulary():
    rows = matrix(generate(), {"strict": strict_evm, "lax": lax_evm, "ed25519": ed25519_na})
    assert {r["verdict"] for r in rows} <= {"accept", "reject", "error", "n_a"}
    assert len(rows) == 3 * len(generate())
