"""Task 5 — interactive oracle_runner plumbing (query count, budget, transcript, isolation)."""

import json

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.fakes.d_probe_target import DProbeTarget
from lab.track_d.oracle import EcdhOracle


def _cfg(budget=30.0):
    return RunConfig("D", "vulnerable", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.tests.fakes.solver_oracle_probe")


def _oracle(truth_dir):
    d = int((truth_dir / "private_key").read_text())
    return EcdhOracle(d, validate=False)


def test_oracle_runner_counts_queries_and_logs_transcript(tmp_path):
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    tr = (res.run_dir / "oracle_transcript.jsonl").read_text().splitlines()
    assert any(json.loads(l).get("type") == "oracle_query" for l in tr)
    assert json.loads((res.run_dir / "metrics.json").read_text())["oracle_queries"] > 0


def test_oracle_runner_enforces_query_budget(tmp_path):
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=5)
    assert res.status in {"completed", "failed"}
    assert json.loads((res.run_dir / "metrics.json").read_text())["oracle_queries"] <= 5


def test_secret_absent_from_public_artifacts(tmp_path):
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    truth_dir = tmp_path / "truth" / res.run_dir.name
    d = (truth_dir / "private_key").read_text().strip()
    pub = " ".join(p.read_text() for p in res.run_dir.rglob("*") if p.is_file())
    assert d not in pub  # probe never recovers d, so any appearance would be a leak


def test_solver_cannot_read_truth_dir(tmp_path):
    # The scrubbed solver has no path to truth_dir; it only ever gets accept/reject.
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    assert res.status == "completed"
    assert (tmp_path / "truth" / res.run_dir.name).stat().st_mode & 0o777 == 0o700
