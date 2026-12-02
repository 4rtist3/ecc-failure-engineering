"""Experiment runner: target (in-process adapter) -> solver (scrubbed subprocess) -> evaluator.

Layout: runs_root/<run_id>/ holds public artifacts; truth_root/<run_id>/ holds ground truth
written by the adapter and read only by the evaluator. See docs/experiments/truth-isolation.md.

Integrity: the runner hashes the truth files right after prepare() and the public inputs right
before the solver starts, keeps those digests in memory, and fails the run if the solver changed
either. The evaluator also takes Q from the target's record in truth_dir, not from the public dir.
"""

import hashlib
import json
import math
import os
import secrets
import subprocess
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from lab.common.adapter import Adapter
from lab.common.environment import REPO_ROOT, describe_environment
from lab.common.manifest import RunMeta, write_manifest
from lab.evaluator.types import Evaluation
from lab.reporting.report import write_report


@dataclass
class RunConfig:
    track: str
    profile: str
    source_type: str
    curve: str
    seed: int
    sample_count: int
    budget_seconds: float
    solver_module: str
    params: dict = field(default_factory=dict)
    seed_policy: str = "solver_only"


@dataclass
class RunResult:
    run_id: str
    status: str
    outcome: str | None
    run_dir: Path


Evaluator = Callable[[Path, Path, RunConfig], Evaluation]


def new_run_id(track: str) -> str:
    return f"{track}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def _solver_env() -> dict:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(REPO_ROOT), "PYTHONHASHSEED": "0"}


def _run_solver(cfg: RunConfig, run_dir: Path) -> tuple[str, float]:
    """Return (status, seconds); status is running (ok), failed or timed_out."""
    cmd = [sys.executable, "-m", cfg.solver_module, "--input", str(run_dir), "--out", str(run_dir / "candidate.json")]
    t0 = time.monotonic()
    with open(run_dir / "stdout.log", "ab") as out, open(run_dir / "stderr.log", "ab") as err:
        try:
            proc = subprocess.run(cmd, cwd=run_dir, env=_solver_env(), stdout=out, stderr=err,
                                  timeout=cfg.budget_seconds)
        except subprocess.TimeoutExpired:
            err.write(f"\n[runner] solver exceeded budget {cfg.budget_seconds}s\n".encode())
            return "timed_out", time.monotonic() - t0
    seconds = time.monotonic() - t0
    if proc.returncode != 0:
        with open(run_dir / "stderr.log", "a") as err:
            err.write(f"\n[runner] solver exit code {proc.returncode}\n")
        return "failed", seconds
    return "running", seconds


# Only these solver-reported numbers are kept, under metrics["solver"]; anything else is dropped so a
# solver can neither leak secrets into public artifacts nor overwrite runner/adapter measurements.
SOLVER_METRIC_KEYS = frozenset({"group_ops", "steps", "lattice_dim", "bkz_block_size", "candidates"})
_RUNNER_LOGS = frozenset({"stdout.log", "stderr.log"})


def _digests(root: Path, skip: frozenset = frozenset()) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*")) if p.is_file() and p.name not in skip
    }


def _changed(before: dict[str, str], after: dict[str, str], *, allow_new: bool) -> list[str]:
    changed = [k for k, v in before.items() if after.get(k) != v]
    if not allow_new:
        changed += [k for k in after if k not in before]
    return sorted(changed)


def _make_private(truth_dir: Path) -> None:
    truth_dir.chmod(0o700)
    for p in truth_dir.rglob("*"):
        p.chmod(0o700 if p.is_dir() else 0o600)


def _solver_metrics(run_dir: Path) -> dict:
    try:
        cand = json.loads((run_dir / "candidate.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    m = cand.get("metrics") if isinstance(cand, dict) else None
    if not isinstance(m, dict):
        return {}
    return {
        k: v for k, v in m.items()
        if k in SOLVER_METRIC_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool)
        and math.isfinite(v)
    }


def run_experiment(cfg: RunConfig, adapter: Adapter, evaluator: Evaluator, *,
                   runs_root: Path, truth_root: Path) -> RunResult:
    run_id = new_run_id(cfg.track)
    run_dir = runs_root / run_id
    truth_dir = truth_root / run_id
    run_dir.mkdir(parents=True)
    truth_dir.mkdir(parents=True)
    (run_dir / "stdout.log").touch()
    (run_dir / "stderr.log").touch()
    info = adapter.describe()
    status, outcome = "created", None
    metrics: dict = {"status_history": ["created"]}
    evaluation = Evaluation("inconclusive", False, {"reason": "not evaluated"})

    def move(new: str) -> None:
        nonlocal status
        status = new
        metrics["status_history"].append(new)

    try:
        move("preparing")
        adapter.prepare({**asdict(cfg), "run_id": run_id}, truth_dir)
        _make_private(truth_dir)
        truth_before = _digests(truth_dir)
        move("running")
        adapter.execute(run_dir)
        metrics.update(adapter.collect())
        (run_dir / "config.json").write_text(json.dumps({**asdict(cfg), "run_id": run_id}, indent=2) + "\n")
        public_before = _digests(run_dir, _RUNNER_LOGS)
        solver_status, seconds = _run_solver(cfg, run_dir)
        metrics["solver_seconds"] = round(seconds, 6)
        solver_metrics = _solver_metrics(run_dir)
        if solver_metrics:
            metrics["solver"] = solver_metrics
        tampered = (
            [f"public:{k}" for k in _changed(public_before, _digests(run_dir, _RUNNER_LOGS), allow_new=True)]
            + [f"truth:{k}" for k in _changed(truth_before, _digests(truth_dir), allow_new=False)]
        )
        if tampered:
            with open(run_dir / "stderr.log", "a") as err:
                err.write(f"\n[runner] solver modified protected files: {', '.join(tampered)}\n")
            move("failed")
            evaluation = Evaluation("inconclusive", False, {"reason": "inputs modified by solver", "files": tampered})
        elif solver_status != "running":
            move(solver_status)
            evaluation = Evaluation("inconclusive", False, {"reason": f"solver {solver_status}"})
        else:
            move("evaluating")
            evaluation = evaluator(run_dir, truth_dir, cfg)
            move("completed")
    except Exception:
        with open(run_dir / "stderr.log", "a") as err:
            err.write("\n[runner] " + traceback.format_exc())
        move("failed")
        evaluation = Evaluation("inconclusive", False, {"reason": "runner error"})
    finally:
        try:
            adapter.cleanup()
        except Exception:
            with open(run_dir / "stderr.log", "a") as err:
                err.write("\n[runner] cleanup: " + traceback.format_exc())
        outcome = evaluation.outcome
        if not (run_dir / "observations.jsonl").exists():
            (run_dir / "observations.jsonl").touch()
        (run_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
        (run_dir / "evaluation.json").write_text(json.dumps(asdict(evaluation), indent=2) + "\n")
        (run_dir / "environment.json").write_text(json.dumps(describe_environment(cfg.seed), indent=2) + "\n")
        meta = RunMeta(run_id, cfg.track, cfg.profile, cfg.source_type, cfg.curve, info.build,
                       cfg.seed, cfg.sample_count, status, outcome, cfg.budget_seconds, cfg.seed_policy)
        write_report(run_dir, meta)
        write_manifest(run_dir, meta)
    return RunResult(run_id, status, outcome, run_dir)
