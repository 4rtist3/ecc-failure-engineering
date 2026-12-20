"""Shared runner support: run ids, scrubbed solver env, integrity digests, metric
scrubbing, and the finalize step that writes a run's public artifacts.

Used by both the one-shot runner (lab.common.runner) and the interactive oracle runner
(lab.common.oracle_runner) so the two share one isolation and reporting contract.
"""

import json
import math
import os
import secrets
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from lab.common.environment import REPO_ROOT, describe_environment
from lab.common.hashing import tree_digests
from lab.common.manifest import RunMeta, write_manifest
from lab.evaluator.types import Evaluation
from lab.reporting.report import write_report

# Only these solver-reported numbers are kept, under metrics["solver"]; anything else is
# dropped so a solver can neither leak secrets into public artifacts nor overwrite
# runner/adapter measurements. Every key here is written by a solver in this repo
# (baselines: group_ops; Track D: candidates; Track E: lattice_dim + candidates) — a key no
# solver can produce would only suggest a measurement that does not exist.
SOLVER_METRIC_KEYS = frozenset({"group_ops", "lattice_dim", "candidates"})

# Runner-written files, excluded from the solver-tamper digests.
RUNNER_LOGS = frozenset({"stdout.log", "stderr.log", "oracle_transcript.jsonl"})


def new_run_id(track: str) -> str:
    return f"{track}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"


def solver_env() -> dict:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(REPO_ROOT), "PYTHONHASHSEED": "0"}


def digests(root: Path, skip: frozenset = frozenset()) -> dict[str, str]:
    """Integrity digests of a tree, read THROUGH symlinks.

    The isolation check compares the tree before and after a solver runs, so it must notice a
    solver that swapped a public file for a link into `truth/` — following links is the point.
    """
    return tree_digests(root, skip=frozenset(skip), follow_symlinks=True)


def changed(before: dict[str, str], after: dict[str, str], *, allow_new: bool) -> list[str]:
    out = [k for k, v in before.items() if after.get(k) != v]
    if not allow_new:
        out += [k for k in after if k not in before]
    return sorted(out)


def make_private(truth_dir: Path) -> None:
    truth_dir.chmod(0o700)
    for p in truth_dir.rglob("*"):
        p.chmod(0o700 if p.is_dir() else 0o600)


def read_candidate(run_dir: Path) -> dict:
    """The solver's candidate.json as a dict, or {} when it is missing or not a JSON object."""
    try:
        cand = json.loads((run_dir / "candidate.json").read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return cand if isinstance(cand, dict) else {}


def candidate_metrics(cand: dict) -> dict:
    """The solver's `metrics` block out of a `read_candidate` dict, or {} when it wrote none.

    A solver that writes no candidate.json is legitimate (nothing was recovered), and `read_candidate`
    then returns {} — callers must never index `cand["metrics"]` directly. Same tolerance as
    `scrub_solver_metrics`, which also refuses a non-object `metrics`.
    """
    m = cand.get("metrics")
    return m if isinstance(m, dict) else {}


def scrub_solver_metrics(run_dir: Path) -> dict:
    """The allowlisted, finite, numeric part of the solver's `metrics` block."""
    m = read_candidate(run_dir).get("metrics")
    if not isinstance(m, dict):
        return {}
    return {
        k: v
        for k, v in m.items()
        if k in SOLVER_METRIC_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    }


def solver_detail(run_dir: Path) -> dict:
    """The solver's own `detail` block, or {} when it wrote none.

    `detail` is list/string valued, so it cannot pass the numeric allowlist above; experiment code
    reads NAMED keys out of it (never the whole block), which keeps a solver from injecting free
    text or unbounded data into a public artifact.
    """
    d = read_candidate(run_dir).get("detail")
    return d if isinstance(d, dict) else {}


def finalize(run_dir: Path, run_id: str, cfg, status: str, metrics: dict, evaluation: Evaluation, info) -> None:
    """Write metrics/evaluation/environment plus manifest and report for a finished run."""
    if not (run_dir / "observations.jsonl").exists():
        (run_dir / "observations.jsonl").touch()
    (run_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    (run_dir / "evaluation.json").write_text(json.dumps(asdict(evaluation), indent=2) + "\n")
    (run_dir / "environment.json").write_text(json.dumps(describe_environment(cfg.seed), indent=2) + "\n")
    meta = RunMeta(
        run_id,
        cfg.track,
        cfg.profile,
        cfg.source_type,
        cfg.curve,
        info.build,
        cfg.seed,
        cfg.sample_count,
        status,
        evaluation.outcome,
        cfg.budget_seconds,
        cfg.seed_policy,
    )
    write_report(run_dir, meta)
    write_manifest(run_dir, meta)
