"""Task 6 — Track D solver (oracle residue recovery + CRT) and evaluator wiring."""

import json

import pytest

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.track_d.oracle import EcdhOracle
from lab.track_d.target import DTarget


def _cfg(profile):
    return RunConfig("D", profile, "synthetic", "toy-p256-shaped", 1, 1, 60.0,
                     "lab.track_d.solver.solve_d")


def _vuln(truth_dir):
    return EcdhOracle(int((truth_dir / "private_key").read_text()), validate=False)


def _fixed(truth_dir):
    return EcdhOracle(int((truth_dir / "private_key").read_text()), validate=True)


def _x_only(truth_dir):
    return EcdhOracle(int((truth_dir / "private_key").read_text()), validate=False, x_only=True)


def test_solver_recovers_against_vulnerable_oracle(tmp_path):
    res = run_oracle_experiment(_cfg("D_missing_validation"), DTarget(), _vuln, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev["outcome"] == "recovered" and ev["verified"] is True


def test_solver_not_recovered_against_fixed_oracle(tmp_path):
    res = run_oracle_experiment(_cfg("fixed"), DTarget(), _fixed, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev["outcome"] == "not_recovered"


def test_solver_reports_partial_not_a_guess_under_ambiguity(tmp_path):
    res = run_oracle_experiment(_cfg("D_missing_validation"), DTarget(), _x_only, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    cand = json.loads((res.run_dir / "candidate.json").read_text())
    assert cand["d"] is None
    assert len(cand["detail"]["ambiguous"]) >= 1
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev["outcome"] == "not_recovered"


def test_fixed_oracle_is_reported_as_rejected_not_ambiguous(tmp_path):
    """A receiver that validates the point refuses every guess: that is `rejected`, never `ambiguous`."""
    res = run_oracle_experiment(_cfg("fixed"), DTarget(), _fixed, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    cand = json.loads((res.run_dir / "candidate.json").read_text())
    assert cand["detail"]["ambiguous"] == []
    assert len(cand["detail"]["rejected"]) >= 1
    assert cand["metrics"]["candidates"] == 0


def test_shared_order_policy_classifies_and_refuses_duplicates():
    """One policy for both Track D solvers: pinned / ambiguous / rejected, and no repeated order."""
    from lab.track_d.solver.orders import classify, collect

    pinned, ambiguous, rejected = classify({5: [], 2: [0], 3: [1, 2]})
    assert (pinned, ambiguous, rejected) == ({2: 0}, [3], [5])
    with pytest.raises(ValueError):
        collect(lambda P, g: False, [((1, 2), 3), ((4, 5), 3)])


def test_collect_keeps_what_the_budget_allowed_and_drops_the_unfinished_order():
    from lab.track_d.oracle_client import OracleBudgetExceeded
    from lab.track_d.solver.orders import collect

    calls = {"n": 0}

    def query(P, g):
        calls["n"] += 1
        if calls["n"] > 5:
            raise OracleBudgetExceeded("budget")
        return g == 1

    # order 3 finishes (3 guesses), order 5 is interrupted: a partial hit list could look pinned
    # when it is not, so the interrupted order is dropped whole
    assert collect(query, [((1, 2), 3), ((4, 5), 5)]) == {3: [1]}
    with pytest.raises(OracleBudgetExceeded):  # a library caller can ask to see the budget instead
        collect(query, [((1, 2), 3)], stop=())
