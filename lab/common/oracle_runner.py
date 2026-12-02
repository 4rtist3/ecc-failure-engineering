"""Interactive oracle runner for Track D.

Unlike the one-shot runner, the solver here queries a live validation oracle. The broker (this
process) holds the oracle built from truth_dir, spawns the scrubbed solver subprocess, and
mediates a JSON request/response channel over inherited pipes: the solver sends (point, guess),
the broker answers only {"accept": bool}, counts queries, enforces the query and time budgets,
and logs each exchange to oracle_transcript.jsonl (excluded from the tamper digests).

The scalar never leaves the broker. Truth isolation, metric scrubbing, tamper detection and
finalize are shared with lab.common.runner via lab.common.run_support.
"""

import json
import os
import select
import subprocess
import sys
import time
import traceback
from dataclasses import asdict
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
from lab.common.runner import Evaluator, RunConfig, RunResult
from lab.evaluator.types import Evaluation

OracleFactory = Callable[[Path], object]  # truth_dir -> object with .query(P, guess) -> bool


def _spawn_solver(cfg: RunConfig, run_dir: Path, req_w: int, resp_r: int, out, err):
    cmd = [sys.executable, "-m", cfg.solver_module, "--input", str(run_dir), "--out", str(run_dir / "candidate.json")]
    env = {**solver_env(), "LAB_ORACLE_REQ_FD": str(req_w), "LAB_ORACLE_RESP_FD": str(resp_r)}
    return subprocess.Popen(cmd, cwd=run_dir, env=env, pass_fds=[req_w, resp_r], stdout=out, stderr=err)


def _broker(proc, req_r: int, resp_w: int, oracle, run_dir: Path, *, budget: float, max_queries: int) -> tuple[str, int]:
    """Serve oracle queries until the solver exits or a budget is spent. Returns (status, queries)."""
    rf = os.fdopen(req_r, "r")
    wf = os.fdopen(resp_w, "w")
    transcript = open(run_dir / "oracle_transcript.jsonl", "a")
    queries = 0
    deadline = time.monotonic() + budget
    status = "running"
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                status = "timed_out"
                break
            ready, _, _ = select.select([req_r], [], [], remaining)
            if not ready:
                proc.kill()
                status = "timed_out"
                break
            line = rf.readline()
            if line == "":  # solver closed the channel (done or crashed)
                break
            msg = json.loads(line)
            if queries >= max_queries:
                wf.write(json.dumps({"accept": False, "error": "budget"}) + "\n")
                wf.flush()
                transcript.write(json.dumps({"type": "oracle_budget", "served": queries}) + "\n")
                break
            queries += 1
            P = None if msg["point"] is None else (int(msg["point"][0]), int(msg["point"][1]))
            accept = bool(oracle.query(P, int(msg["guess"])))
            wf.write(json.dumps({"accept": accept}) + "\n")
            wf.flush()
            transcript.write(json.dumps({"type": "oracle_query", "point": msg["point"], "guess": msg["guess"], "accept": accept}) + "\n")
    finally:
        transcript.close()
        wf.close()
        rf.close()
    return status, queries


def run_oracle_experiment(cfg: RunConfig, adapter: Adapter, oracle_factory: OracleFactory,
                          evaluator: Evaluator, *, runs_root: Path, truth_root: Path,
                          max_queries: int) -> RunResult:
    run_id = new_run_id(cfg.track)
    run_dir = runs_root / run_id
    truth_dir = truth_root / run_id
    run_dir.mkdir(parents=True)
    truth_dir.mkdir(parents=True)
    (run_dir / "stdout.log").touch()
    (run_dir / "stderr.log").touch()
    info = adapter.describe()
    status, outcome = "created", None
    metrics: dict = {"status_history": ["created"], "oracle_queries": 0}
    evaluation = Evaluation("inconclusive", False, {"reason": "not evaluated"})

    def move(new: str) -> None:
        nonlocal status
        status = new
        metrics["status_history"].append(new)

    try:
        move("preparing")
        adapter.prepare({**asdict(cfg), "run_id": run_id}, truth_dir)
        make_private(truth_dir)
        oracle = oracle_factory(truth_dir)
        truth_before = digests(truth_dir)
        move("running")
        adapter.execute(run_dir)
        metrics.update(adapter.collect())
        (run_dir / "config.json").write_text(json.dumps({**asdict(cfg), "run_id": run_id}, indent=2) + "\n")
        public_before = digests(run_dir, RUNNER_LOGS)

        req_r, req_w = os.pipe()   # solver -> broker
        resp_r, resp_w = os.pipe() # broker -> solver
        t0 = time.monotonic()
        with open(run_dir / "stdout.log", "ab") as out, open(run_dir / "stderr.log", "ab") as err:
            proc = _spawn_solver(cfg, run_dir, req_w, resp_r, out, err)
            os.close(req_w)
            os.close(resp_r)
            solver_status, queries = _broker(proc, req_r, resp_w, oracle, run_dir,
                                             budget=cfg.budget_seconds, max_queries=max_queries)
            try:
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
        metrics["oracle_queries"] = queries
        metrics["solver_seconds"] = round(time.monotonic() - t0, 6)
        solver_metrics = scrub_solver_metrics(run_dir)
        if solver_metrics:
            metrics["solver"] = solver_metrics

        if solver_status == "timed_out":
            move("timed_out")
            evaluation = Evaluation("inconclusive", False, {"reason": "solver timed_out"})
        elif rc != 0:
            move("failed")
            evaluation = Evaluation("inconclusive", False, {"reason": f"solver exit {rc}"})
        else:
            tampered = (
                [f"public:{k}" for k in changed(public_before, digests(run_dir, RUNNER_LOGS), allow_new=True)]
                + [f"truth:{k}" for k in changed(truth_before, digests(truth_dir), allow_new=False)]
            )
            if tampered:
                move("failed")
                evaluation = Evaluation("inconclusive", False, {"reason": "inputs modified by solver", "files": tampered})
            else:
                move("evaluating")
                evaluation = evaluator(run_dir, truth_dir, cfg)
                move("completed")
    except Exception:
        with open(run_dir / "stderr.log", "a") as err:
            err.write("\n[oracle_runner] " + traceback.format_exc())
        move("failed")
        evaluation = Evaluation("inconclusive", False, {"reason": "runner error"})
    finally:
        try:
            adapter.cleanup()
        except Exception:
            with open(run_dir / "stderr.log", "a") as err:
                err.write("\n[oracle_runner] cleanup: " + traceback.format_exc())
        outcome = evaluation.outcome
        finalize(run_dir, run_id, cfg, status, metrics, evaluation, info)
    return RunResult(run_id, status, outcome, run_dir)
