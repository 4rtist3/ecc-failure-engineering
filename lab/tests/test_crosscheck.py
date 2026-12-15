"""Task 13 — independent solver cross-check on synthetic HNP data (agree, or honestly `unavailable`)."""

from lab.track_e.crosscheck import cross_check


def test_crosscheck_agrees_or_marks_unavailable():
    out = cross_check(seed=5)
    assert out["status"] in {"agree", "unavailable"}, out   # "disagree" is a failure
    if out["status"] == "unavailable":
        assert out["reason"]
    else:
        assert out["ours"] == out["independent"] and out["verified"] is True
