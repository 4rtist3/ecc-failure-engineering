"""Task 7 — Track D D05 before/after comparison (vulnerable vs fixed)."""

from lab.track_d.experiments.run_d import compare


def test_compare_shows_vulnerable_recovers_fixed_does_not(tmp_path):
    out = compare(tmp_path / "runs", tmp_path / "truth", seed=1, budget=60.0, max_queries=100000)
    assert out["D_missing_validation"]["outcome"] == "recovered"
    assert out["fixed"]["outcome"] == "not_recovered"
    assert out["D_missing_validation"]["oracle_queries"] > 0
    assert out["fixed"]["residues_recovered"] == 0


def test_impact_separates_envelope_from_wallet(tmp_path):
    out = compare(tmp_path / "runs", tmp_path / "truth", seed=1, budget=60.0, max_queries=100000)
    assert out["impact"]["breaks"] == "confidentiality_envelope"
    assert out["impact"]["not"] == "wallet_authorization"
