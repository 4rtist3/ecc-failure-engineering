import json
import re
import subprocess
import time
from pathlib import Path

from lab.common.manifest import verify_manifest
from lab.common.runner import RunConfig, new_run_id, run_experiment
from lab.evaluator.types import Evaluation
from lab.tests.fakes.fake_adapter import FakeAdapter

STANDARD = {"manifest.json", "observations.jsonl", "metrics.json", "evaluation.json",
            "environment.json", "stdout.log", "stderr.log", "report.md"}


def _cfg(solver="lab.tests.fakes.solver_ok", budget=30.0):
    return RunConfig("A", "standard", "synthetic", "toy17", 7, 1, budget, solver, {})


def _eval(public_dir: Path, truth_dir: Path, cfg) -> Evaluation:
    return Evaluation("recovered", True, {})


def _run(tmp_path, cfg, adapter=None):
    adapter = adapter or FakeAdapter()
    res = run_experiment(cfg, adapter, _eval, runs_root=tmp_path / "runs", truth_root=tmp_path / "truth")
    return res, adapter


def test_new_run_id_format():
    a, b = new_run_id("A"), new_run_id("A")
    assert re.fullmatch(r"A-\d{8}T\d{6}Z-[0-9a-f]{6}", a)
    assert a != b


def test_happy_path(tmp_path):
    res, adapter = _run(tmp_path, _cfg())
    assert res.status == "completed" and res.outcome == "recovered"
    assert STANDARD <= {p.name for p in res.run_dir.iterdir()}
    assert verify_manifest(res.run_dir) == []
    assert adapter.cleaned
    assert "solver ok" in (res.run_dir / "stdout.log").read_text()
    assert json.loads((res.run_dir / "metrics.json").read_text())["queries"] == 1


def test_truth_not_in_public(tmp_path):
    res, adapter = _run(tmp_path, _cfg())
    assert (tmp_path / "truth" / res.run_id / "secret.txt").read_text() == adapter.sentinel
    for p in res.run_dir.rglob("*"):
        if p.is_file():
            assert adapter.sentinel not in p.read_text(errors="ignore"), p.name


def test_solver_env_scrubbed(tmp_path, monkeypatch):
    monkeypatch.setenv("ECCLAB_TRUTH_ROOT", str(tmp_path / "truth"))
    res, _ = _run(tmp_path, _cfg("lab.tests.fakes.solver_peek"))
    cand = json.loads((res.run_dir / "candidate.json").read_text())
    assert not [k for k in cand["env"] if "TRUTH" in k]
    assert Path(cand["cwd"]).resolve() == res.run_dir.resolve()


def test_solver_crash(tmp_path):
    res, _ = _run(tmp_path, _cfg("lab.tests.fakes.solver_crash"))
    assert res.status == "failed" and res.outcome == "inconclusive"
    assert "about to crash" in (res.run_dir / "stderr.log").read_text()
    assert verify_manifest(res.run_dir) == []


def test_solver_timeout(tmp_path):
    t0 = time.monotonic()
    res, _ = _run(tmp_path, _cfg("lab.tests.fakes.solver_sleep", budget=0.5))
    assert time.monotonic() - t0 < 3
    assert res.status == "timed_out" and res.outcome == "inconclusive"
    assert verify_manifest(res.run_dir) == []


def test_adapter_prepare_raises(tmp_path):
    res, adapter = _run(tmp_path, _cfg(), FakeAdapter(fail_prepare=True))
    assert res.status == "failed"
    assert adapter.cleaned
    assert "prepare exploded" in (res.run_dir / "stderr.log").read_text()
    assert verify_manifest(res.run_dir) == []


def test_environment_json(tmp_path):
    res, _ = _run(tmp_path, _cfg())
    env = json.loads((res.run_dir / "environment.json").read_text())
    assert {"python", "machine", "system", "cpu_model", "git_commit", "seed"} <= set(env)
    assert env["seed"] == 7


def test_environment_git_commit_prefers_env_then_git_then_unknown(monkeypatch):
    """`environment.json` phải ghi đúng commit như manifest: `$GIT_COMMIT` thắng (container `ecclab/lab`
    không giải được `.git` của host), không có biến thì hỏi `git`, hỏng thì `"unknown"` — không bịa."""
    from lab.common.environment import git_commit

    monkeypatch.setenv("GIT_COMMIT", "a" * 40)
    assert git_commit() == ("a" * 40, "env GIT_COMMIT")

    monkeypatch.delenv("GIT_COMMIT")
    monkeypatch.setattr("lab.common.environment.subprocess.run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, stdout="b" * 40 + "\n", stderr=""))
    assert git_commit() == ("b" * 40, "git rev-parse HEAD")

    def _no_git(*a, **k):
        raise OSError("git not found")

    monkeypatch.setattr("lab.common.environment.subprocess.run", _no_git)
    assert git_commit()[0] == "unknown"


def test_rerun_same_config_gets_new_run(tmp_path):
    r1, _ = _run(tmp_path, _cfg())
    r2, _ = _run(tmp_path, _cfg())
    assert r1.run_id != r2.run_id and r1.run_dir.exists() and r2.run_dir.exists()


def test_solver_metrics_and_config_recorded(tmp_path):
    res, _ = _run(tmp_path, _cfg())
    assert json.loads((res.run_dir / "metrics.json").read_text())["solver"]["group_ops"] == 42
    config = json.loads((res.run_dir / "config.json").read_text())
    assert config["seed"] == 7 and config["budget_seconds"] == 30.0
