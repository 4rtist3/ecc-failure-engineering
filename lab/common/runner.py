"""Experiment runner: target (in-process adapter) -> solver (scrubbed subprocess) -> evaluator.

Layout: runs_root/<run_id>/ holds public artifacts; truth_root/<run_id>/ holds ground truth
written by the adapter and read only by the evaluator. See docs/experiments/truth-isolation.md.

Integrity: the runner hashes the truth files right after prepare() and the public inputs right
before the solver starts, keeps those digests in memory, and fails the run if the solver changed
either. The evaluator also takes Q from the target's record in truth_dir, not from the public dir.

Shared run-id / isolation / finalize helpers live in lab.common.run_support, used here and by
lab.common.oracle_runner.
"""

import json
import subprocess
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from lab.common.adapter import Adapter
from lab.common.run_support import (
    RUNNER_LOGS,
    changed,
    digests,
    finalize,
    make_private,
    new_run_id,
    scrub_solver_metrics,
    solver_env,
)
from lab.evaluator.types import Evaluation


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


def _run_solver(cfg: RunConfig, run_dir: Path) -> tuple[str, float]:
    """Return (status, seconds); status is running (ok), failed or timed_out."""
    cmd = [sys.executable, "-m", cfg.solver_module, "--input", str(run_dir), "--out", str(run_dir / "candidate.json")]
    t0 = time.monotonic()
    with open(run_dir / "stdout.log", "ab") as out, open(run_dir / "stderr.log", "ab") as err:
        try:
            proc = subprocess.run(cmd, cwd=run_dir, env=solver_env(), stdout=out, stderr=err,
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
        make_private(truth_dir)
        truth_before = digests(truth_dir)
        move("running")
        adapter.execute(run_dir)
        metrics.update(adapter.collect())
        (run_dir / "config.json").write_text(json.dumps({**asdict(cfg), "run_id": run_id}, indent=2) + "\n")
        public_before = digests(run_dir, RUNNER_LOGS)
        solver_status, seconds = _run_solver(cfg, run_dir)
        metrics["solver_seconds"] = round(seconds, 6)
        solver_metrics = scrub_solver_metrics(run_dir)
        if solver_metrics:
            metrics["solver"] = solver_metrics
        tampered = (
            [f"public:{k}" for k in changed(public_before, digests(run_dir, RUNNER_LOGS), allow_new=True)]
            + [f"truth:{k}" for k in changed(truth_before, digests(truth_dir), allow_new=False)]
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
        finalize(run_dir, run_id, cfg, status, metrics, evaluation, info)
    return RunResult(run_id, status, outcome, run_dir)
