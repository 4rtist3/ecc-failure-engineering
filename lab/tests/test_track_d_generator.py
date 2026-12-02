"""Task 3 — Track D generator D4 (point fixtures with expected classification)."""

import json

from lab.common.invalid_curve import TARGET, classify_point
from lab.track_d.generator.gen_points import generate, write


def test_generator_covers_all_classes():
    classes = {f["class"] for f in generate()}
    assert classes == {"valid", "infinity", "out_of_range", "off_curve", "subgroup"}


def test_expected_matches_reference_classifier():
    for f in generate():
        P = None if f["x"] is None else (int(f["x"]), int(f["y"]))
        assert classify_point(TARGET, P) == f["expected"]


def test_valid_controls_present_for_over_rejection_detection():
    assert sum(f["class"] == "valid" for f in generate()) >= 2


def test_subgroup_fixtures_carry_curve_and_provenance():
    sub = [f for f in generate() if f["class"] == "subgroup"]
    assert sub
    for f in sub:
        assert f["expected"] == "invalid_subgroup"
        assert f["curve_b"] and f["provenance"]


def test_fixture_ids_unique():
    fx = generate()
    assert len({f["id"] for f in fx}) == len(fx)


def test_write_emits_target_and_points(tmp_path):
    out = tmp_path / "points.json"
    write(out)
    data = json.loads(out.read_text())
    assert data["target"]["n"] == str(TARGET.n)
    assert len(data["points"]) == len(generate())
