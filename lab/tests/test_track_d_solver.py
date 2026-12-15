"""Task 6 — Track D solver (oracle residue recovery + CRT) and evaluator wiring."""

import json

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
