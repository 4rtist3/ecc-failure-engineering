"""Task 7 — Track D D05 before/after comparison (vulnerable vs fixed)."""

import json

from lab.common.invalid_curve import small_order_points
from lab.track_d.experiments.run_d import Q_GRID, compare, run_side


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


def test_order_policy_shows_up_in_the_comparison(tmp_path):
    """The fixed receiver rejects every small order; the vulnerable one pins each of them exactly
    once — the two lists are what the report quotes (`rejected = {3,7,11,37,53}`, `ambiguous = ∅`)."""
    out = compare(tmp_path / "runs", tmp_path / "truth", seed=1, budget=60.0, max_queries=100000)
    assert sorted(int(r) for r in out["fixed"]["rejected"]) == [3, 7, 11, 37, 53]
    assert out["fixed"]["ambiguous"] == []
    assert out["D_missing_validation"]["rejected"] == []
    assert out["D_missing_validation"]["ambiguous"] == []
    assert out["D_missing_validation"]["residues_recovered"] == 5


def test_run_side_labels_the_receiver_from_the_profile(tmp_path):
    fixed = run_side("fixed", tmp_path / "runs", tmp_path / "truth", seed=1, budget=60.0, max_queries=100000)
    assert fixed["receiver"] == "point-validation=on"
    assert fixed["outcome"] == "not_recovered"
    faulty = run_side("D_missing_validation", tmp_path / "runs2", tmp_path / "truth2",
                      seed=1, budget=60.0, max_queries=100000)
    assert faulty["receiver"] == "point-validation=off"
    assert faulty["outcome"] == "recovered"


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


def test_q_grid_is_the_precommitted_budget_list():
    """The grid brackets the queries the attack needs (sum of the subgroup orders) on both sides;
    it is fixed in the code before running, never tuned to the result."""
    needed = sum(r for _, r, _ in small_order_points(200))
    assert needed == 111
    assert Q_GRID == [20, 40, 60, 80, 100, 111, 140, 200]
    assert max(q for q in Q_GRID if q < needed) == 100 and min(q for q in Q_GRID if q >= needed) == 111


def test_main_comparison_writes_only_into_the_given_roots(tmp_path, capsys):
    """`main()` used to hard-code `<repo>/runtime/truth`, so it could not be exercised at all."""
    from lab.track_d.experiments.run_d import main

    assert main(["--runs-root", str(tmp_path / "runs"), "--truth-root", str(tmp_path / "truth")]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["D_missing_validation"]["outcome"] == "recovered"
    assert out["fixed"]["outcome"] == "not_recovered"
    written = sorted((tmp_path / "runs" / "track-d").glob("*/comparison.json"))
    assert len(written) == 1
    assert set(json.loads(written[0].read_text())) == {"D_missing_validation", "fixed", "impact"}


def test_main_sweep_keeps_the_trials_out_of_the_evidence_root(tmp_path, capsys):
    """The per-trial runs carry the recovered scalar: they belong under `--scratch-root`, and the
    sweep must leave nothing but the aggregate behind."""
    from lab.track_d.experiments.run_d import main

    scratch = tmp_path / "scratch"
    assert main(["--sweep-q", "--seeds", "1", "--qs", "20,100000",
                 "--runs-root", str(tmp_path / "runs"), "--scratch-root", str(scratch)]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [r["Q"] for r in rows] == [20, 100000]
    assert rows[0]["recovered"] == 0 and rows[1]["recovered"] == 1
    assert len(list((tmp_path / "runs" / "track-d").glob("*/sweep_q.json"))) == 1
    assert not list((tmp_path / "runs" / "track-d").glob("*/candidate.json"))
    assert not scratch.exists()  # wiped, whatever happened


def test_a_run_without_a_candidate_reports_zero_residues(tmp_path, monkeypatch):
    """A solver that writes no candidate.json is legitimate (`read_candidate` -> {}): the comparison must
    record "nothing recovered" instead of raising KeyError on `metrics.candidates`."""
    import lab.track_d.experiments.run_d as run_d
    from lab.common.runner import RunResult

    run_dir = tmp_path / "runs" / "D-nocand"
    run_dir.mkdir(parents=True)
    (run_dir / "metrics.json").write_text(json.dumps({"oracle_queries": 12}))
    (run_dir / "evaluation.json").write_text(json.dumps({"outcome": "not_recovered", "ok": False, "detail": {}}))

    def fake_run(cfg, adapter, oracle_factory, evaluator, *, runs_root, truth_root, max_queries):
        return RunResult("D-nocand", "completed", "not_recovered", run_dir)

    monkeypatch.setattr(run_d, "run_oracle_experiment", fake_run)
    side = run_d._run("fixed", tmp_path / "runs", tmp_path / "truth", seed=1, budget=1.0, max_queries=1)
    assert side["residues_recovered"] == 0 and side["outcome"] == "not_recovered"
    assert side["oracle_queries"] == 12 and side["ambiguous"] == [] and side["rejected"] == []
