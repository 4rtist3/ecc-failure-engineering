"""Regression tests for findings of the M1 final review (C1, I1)."""
import json
import stat

from lab.baselines.ecdlp.target import EcdlpToyTarget
from lab.common.manifest import verify_manifest
from lab.common.runner import RunConfig, run_experiment
from lab.evaluator.key_recovery import evaluate_key_recovery


def _run(tmp_path, solver):
    cfg = RunConfig("A", "standard", "synthetic", "toy16", 1, 1, 30.0, solver, {})
    return run_experiment(cfg, EcdlpToyTarget(), evaluate_key_recovery,
                          runs_root=tmp_path / "runs", truth_root=tmp_path / "truth")


def test_solver_rewriting_public_q_and_forging_truth_is_not_recovered(tmp_path):
    res = _run(tmp_path, "lab.tests.fakes.solver_cheat")
    assert res.outcome != "recovered"
    assert res.status == "failed"
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert "modified" in ev["detail"]["reason"]


def test_solver_forging_truth_files_only_is_not_recovered(tmp_path):
    res = _run(tmp_path, "lab.tests.fakes.solver_cheat_truth")
    assert res.outcome != "recovered"
    assert res.status == "failed"


def test_truth_dir_is_private(tmp_path):
    res = _run(tmp_path, "lab.baselines.ecdlp.solve_bsgs")
    truth = tmp_path / "truth" / res.run_id
    assert stat.S_IMODE(truth.stat().st_mode) == 0o700
    for p in truth.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600, p.name


def test_honest_solver_still_recovered(tmp_path):
    res = _run(tmp_path, "lab.baselines.ecdlp.solve_bsgs")
    assert (res.status, res.outcome) == ("completed", "recovered")
    assert verify_manifest(res.run_dir) == []


def test_solver_metrics_allowlisted_and_namespaced(tmp_path):
    res = _run(tmp_path, "lab.tests.fakes.solver_metrics_abuse")
    truth_d = (tmp_path / "truth" / res.run_id / "private_key").read_text().strip()
    m = json.loads((res.run_dir / "metrics.json").read_text())
    assert m["solver"] == {"group_ops": 5}
    assert m["solver_seconds"] > 0.0001
    assert m["n_bits"] == 16
    assert "leak" not in json.dumps(m)
    for name in ("metrics.json", "report.md", "evaluation.json"):
        assert truth_d not in (res.run_dir / name).read_text(), name
