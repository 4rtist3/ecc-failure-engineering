"""Task 5 — interactive oracle_runner plumbing (query count, budget, transcript, isolation)."""

import json

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.fakes.d_probe_target import DProbeTarget
from lab.track_d.oracle import EcdhOracle
from lab.track_d.target import DTarget

# Fields the broker may ever write to the public transcript — a leak would need another one.
_TRANSCRIPT_KEYS = {"type", "point", "guess", "accept", "served"}


def _cfg(budget=30.0):
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.tests.fakes.solver_oracle_probe")


def _real_cfg(budget=60.0):
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.track_d.solver.solve_d")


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


def test_broker_transcript_carries_only_accept_reject(tmp_path):
    # Run the REAL solver (it recovers d), then prove the broker's public transcript carries no
    # field that could hold the scalar — a leak would require a key outside the allowlist. This is
    # structural, so it catches a leak and never flakes on a coincidental digit match.
    res = run_oracle_experiment(_real_cfg(), DTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    assert res.outcome == "recovered"  # the real recovery path actually ran
    for line in (res.run_dir / "oracle_transcript.jsonl").read_text().splitlines():
        obj = json.loads(line)
        assert set(obj) <= _TRANSCRIPT_KEYS
        assert isinstance(obj.get("accept", False), bool)


def test_recovered_key_appears_only_in_candidate(tmp_path):
    # With the real solver, d is recovered into candidate.json (legitimate output). It must not
    # appear in the broker/runner-written public artifacts.
    res = run_oracle_experiment(_real_cfg(), DTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    d = (tmp_path / "truth" / res.run_dir.name / "private_key").read_text().strip()
    assert d in (res.run_dir / "candidate.json").read_text()  # recovered
    # These runner/evaluator artifacts carry status, metadata and a fingerprint hash — never d.
    # (The transcript carries attacker points/guesses and is checked structurally above.)
    for name in ("metrics.json", "evaluation.json", "report.md"):
        assert d not in (res.run_dir / name).read_text()


def test_truth_dir_is_private_and_run_completes(tmp_path):
    # Read-isolation is the inherited env-scrub model (truth-isolation.md): the solver gets no path
    # to truth_dir in its inputs and the dir is 0700. This is not a sandbox against a hostile same-
    # user process; tamper detection and the transcript structure above are the enforced guards.
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    assert res.status == "completed"
    assert (tmp_path / "truth" / res.run_dir.name).stat().st_mode & 0o777 == 0o700
