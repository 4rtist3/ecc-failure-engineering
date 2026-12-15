"""Task 13 — independent solver cross-check on synthetic HNP data."""

from lab.track_e.crosscheck import cross_check


def test_crosscheck_agrees_or_marks_unavailable():
    out = cross_check(seed=5)
    # the in-tree independent solver is always available: it must AGREE (a bug/crash must not hide as `unavailable`)
    assert out["status"] == "agree", out
    assert out["ours"] == out["independent"] and out["verified"] is True
    # the external reference (bdd-predicate / BreakingECDSAwithLLL) may honestly be unavailable (REQ-partial)
    assert out["external_status"] in {"agree", "unavailable"}
