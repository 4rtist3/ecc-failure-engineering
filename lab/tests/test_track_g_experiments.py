"""Task 12 — Track G fixed policy G05 before/after regression."""

from lab.track_g.experiments.run_g import before_after
from lab.track_g.mutations.gen_mutations import generate


def test_fixed_policy_blocks_all_mutations_keeps_valid(tmp_path):
    out = before_after(tmp_path)
    fixed = {r["fixture_id"]: r["verdict"] for r in out["fixed"]}
    for f in generate():
        if f["class"] == "valid":
            assert fixed[f["id"]] == "accept"
        elif f["expected_policy"] == "reject":
            assert fixed[f["id"]] == "reject"
    assert out["regressions"] == []  # không reject nhầm ca hợp lệ


def test_before_after_shows_malleable_regression_closed(tmp_path):
    out = before_after(tmp_path)
    before = {r["fixture_id"]: r["verdict"] for r in out["before"]}
    mid = next(f["id"] for f in generate() if f["class"] == "malleable")
    assert before[mid] == "accept"       # lax chấp nhận malleable
    assert mid in out["closed"]          # fixed strict đã chặn
