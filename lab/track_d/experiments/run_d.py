"""Track D D05: run the same input/budget against the D_missing_validation and fixed receivers and
compare query cost and outcome. Recovering the receiver's static ECDH key breaks the
confidentiality of JWE envelopes addressed to it; it does NOT expose the wallet signing key.
"""

import json
from pathlib import Path

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.run_support import candidate_metrics, read_candidate, solver_detail
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.track_d.oracle import EcdhOracle
from lab.track_d.target import DTarget


def _read_d(truth_dir: Path) -> int:
    return int((truth_dir / "private_key").read_text())


def _validate_point(profile: str) -> bool:
    """The receiver's point validation, read from deploy/profiles/<profile>.yaml — the only source."""
    from lab.common.faults import load_profile

    return load_profile(profile).receiver.validate_point


def _run(profile: str, runs_root: Path, truth_root: Path, *, seed, budget, max_queries) -> dict:
    """Point validation comes from the profile, never from the caller's mood: the profile is the
    only thing that differs between the two sides of a comparison."""
    validate = _validate_point(profile)
    cfg = RunConfig("D", profile, "synthetic", "toy-p256-shaped", seed, 1, budget, "lab.track_d.solver.solve_d")
    res = run_oracle_experiment(cfg, DTarget(), lambda td: EcdhOracle(_read_d(td), validate=validate),
                                evaluate_key_recovery, runs_root=runs_root, truth_root=truth_root, max_queries=max_queries)
    cand = read_candidate(res.run_dir)
    cand_metrics = candidate_metrics(cand)
    detail = solver_detail(res.run_dir)
    metrics = json.loads((res.run_dir / "metrics.json").read_text())
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    return {
        "run_id": res.run_id,
        "run_dir": str(res.run_dir),
        "status": res.status,
        "outcome": ev["outcome"],
        "oracle_queries": metrics["oracle_queries"],
        # A solver that wrote no candidate recovered nothing: 0, never a KeyError.
        "residues_recovered": cand_metrics.get("candidates", 0),
        "ambiguous": detail.get("ambiguous", []),
        "rejected": detail.get("rejected", []),
    }


def _out_dir(runs_root: Path) -> Path:
    from lab.common.paths import new_run_dir

    return new_run_dir(runs_root / "track-d")


def run_side(profile: str, runs_root: Path, truth_root: Path, *, seed: int, budget: float, max_queries: int) -> dict:
    """One receiver configuration only (Proposal 7.10: mỗi lần thử chỉ bật lỗi liên quan).
    profile=D_missing_validation → no point validation; profile=fixed → validates before d·P."""
    validate = _validate_point(profile)
    side = _run(profile, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    side["receiver"] = f"point-validation={'on' if validate else 'off'}"
    side["breaks"] = "confidentiality_envelope"
    side["not"] = "wallet_authorization"
    out_dir = _out_dir(runs_root)
    (out_dir / "comparison.json").write_text(json.dumps({profile: side}, indent=2) + "\n")
    side["run_dir"] = str(out_dir)
    return side


def compare(runs_root: Path, truth_root: Path, *, seed: int, budget: float, max_queries: int) -> dict:
    faulty = _run("D_missing_validation", runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    fixed = _run("fixed", runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    out = {
        "D_missing_validation": faulty,
        "fixed": fixed,
        "impact": {"breaks": "confidentiality_envelope", "not": "wallet_authorization"},
    }
    out_dir = _out_dir(runs_root)
    (out_dir / "comparison.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


#: Pre-committed query budgets for the success-vs-Q sweep (Proposal §5.1.2, REQ-25). The attack needs
#: 111 oracle queries to pin all five subgroup residues, so the grid brackets that number on both sides
#: instead of being tuned after the fact. Fixed BEFORE running, like `run_e.GRID`.
Q_GRID = [20, 40, 60, 80, 100, 111, 140, 200]


def sweep_q(budgets: list[int], seeds: list[int], runs_root: Path, truth_root: Path,
            *, trials_root: Path | None = None) -> list[dict]:
    """Success rate of the invalid-curve attack on the VULNERABLE receiver as the oracle-query budget Q varies.

    Only the aggregate `sweep_q.json` is evidence: the per-trial runs are scratch (they carry
    `candidate.json` with the recovered scalar), exactly like `run_e.sweep` keeps no per-trial artifacts.
    Pass `trials_root` to keep those runs out of `runs/`; without it they land next to the aggregate.
    """
    from lab.track_e.experiments.run_e import sweep_rows

    scratch = Path(trials_root) if trials_root is not None else Path(runs_root)

    def trial(q: int, seed: int) -> bool:
        side = _run("D_missing_validation", scratch, truth_root, seed=seed, budget=120.0, max_queries=q)
        return side["outcome"] == "recovered"

    rows = sweep_rows(budgets, trial, seeds, "Q")
    out_dir = _out_dir(runs_root)
    (out_dir / "sweep_q.json").write_text(json.dumps({"seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


def main(argv=None) -> int:
    """CLI entry point. Default = the D05 before/after comparison; `--sweep-q` = the success-vs-Q sweep.

    `python -m lab.track_d.experiments.run_d --sweep-q --seeds 10` writes
    runs/track-d/<stamp>/sweep_q.json — the artifact `lab.reporting.charts` turns into
    track-d-success-vs-q.png. `--qs` overrides the pre-committed `Q_GRID`; `--runs-root`,
    `--truth-root` and `--scratch-root` move every write out of the repo (the sweep keeps its
    per-trial runs under `--scratch-root` and wipes them).
    """
    import argparse
    import shutil

    from lab.common.environment import REPO_ROOT

    ap = argparse.ArgumentParser(prog="python -m lab.track_d.experiments.run_d")
    ap.add_argument("--sweep-q", action="store_true", help="success-vs-Q sweep (writes sweep_q.json)")
    ap.add_argument("--seeds", type=int, default=10, help="public seeds 1..SEEDS (default 10)")
    ap.add_argument("--qs", default="", help="comma-separated query budgets for --sweep-q (default: Q_GRID)")
    ap.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs", help="where evidence goes")
    ap.add_argument("--truth-root", type=Path, default=REPO_ROOT / "runtime" / "truth",
                    help="ground truth of the comparison run (0700, never committed)")
    ap.add_argument("--scratch-root", type=Path, default=REPO_ROOT / "runtime" / "d-sweep-q",
                    help="throwaway root for the --sweep-q per-trial runs; removed afterwards")
    args = ap.parse_args(argv)
    seeds = list(range(1, args.seeds + 1))
    if not args.sweep_q:
        print(json.dumps(compare(args.runs_root, args.truth_root,
                                 seed=1, budget=60.0, max_queries=100000), indent=2))
        return 0
    qs = [int(x) for x in args.qs.split(",") if x.strip()] or list(Q_GRID)
    # per-trial runs are scratch: they hold the recovered scalar, and only the aggregate is evidence
    scratch = args.scratch_root
    shutil.rmtree(scratch, ignore_errors=True)
    try:
        rows = sweep_q(qs, seeds, args.runs_root, scratch / "truth", trials_root=scratch / "runs")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print(json.dumps(rows, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
