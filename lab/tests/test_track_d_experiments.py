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


def test_d_sweep_varies_query_budget(tmp_path):
    from lab.track_d.experiments.run_d import sweep_q

    rows = sweep_q([50, 100000], seeds=[1, 2], runs_root=tmp_path / "runs", truth_root=tmp_path / "truth")
    assert len({r["Q"] for r in rows}) > 1
    for r in rows:
        assert {"Q", "trials", "recovered", "rate", "ci_low", "ci_high"} <= set(r)
        assert r["trials"] == 2
        assert r["ci_low"] <= r["rate"] <= r["ci_high"]
    by_q = {r["Q"]: r["rate"] for r in rows}
    assert by_q[100000] >= by_q[50]       # more queries never hurt
    assert by_q[100000] == 1.0            # vulnerable receiver falls given a full budget
    assert by_q[50] == 0.0                # a tiny budget cannot pin the key
