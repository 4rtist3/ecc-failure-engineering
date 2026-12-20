"""Task 13 — independent solver cross-check on synthetic HNP data."""

from lab.track_e.crosscheck import EXTERNAL, cross_check


def test_crosscheck_agrees_or_marks_unavailable():
    out = cross_check(seed=5)
    # the in-tree independent solver is always available: it must AGREE (a bug/crash must not hide as `unavailable`)
    assert out["status"] == "agree", out
    assert out["ours"] == out["independent"] and out["verified"] is True
    # The external reference (bdd-predicate / BreakingECDSAwithLLL) is not vendored and the lab is offline, so
    # EVERY return path reports exactly `unavailable` — `in {"agree", "unavailable"}` could never see a forged
    # cross-check, because the module hardcodes the second value.
    assert out["external_status"] == "unavailable", out
    assert out["external"] == EXTERNAL, out


def test_external_reason_is_pinned():
    """The reason string is provenance, not filler: pin it so a silent rewrite of the claim is visible."""
    assert EXTERNAL == "bdd-predicate / BreakingECDSAwithLLL: not vendored, lab is offline"
