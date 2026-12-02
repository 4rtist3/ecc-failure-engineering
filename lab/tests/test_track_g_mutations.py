"""Task 9 — Track G mutation corpus D5 (fixtures with expected policy)."""

from lab.common.secp256k1 import verify
from lab.track_g.mutations.gen_mutations import generate


def _pub(f):
    return (int(f["pubkey"]["x"]), int(f["pubkey"]["y"]))


def test_valid_control_verifies():
    v = [f for f in generate() if f["class"] == "valid"]
    assert v
    for f in v:
        assert verify(_pub(f), int(f["message_hex"], 16), int(f["sig"]["r"]), int(f["sig"]["s"]))


def test_mutation_classes_present_with_policy():
    cls = {f["class"]: f["expected_policy"] for f in generate()}
    assert {"valid", "encoding", "range", "length", "field", "malleable"} <= set(cls)
    assert cls["valid"] == "accept"
    assert cls["malleable"] == "reject"


def test_same_message_bytes_across_fixtures():
    msgs = [f["message_hex"] for f in generate() if f["scheme"] == "secp256k1"]
    assert msgs.count(max(set(msgs), key=msgs.count)) >= 3  # nhiều fixture dùng chung message


def test_provenance_and_unique_ids():
    fx = generate()
    assert all(f["provenance"] for f in fx)
    assert len({f["id"] for f in fx}) == len(fx)
