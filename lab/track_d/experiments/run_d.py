"""Track D D05: run the same input/budget against the D_missing_validation and fixed receivers and
compare query cost and outcome. Recovering the receiver's static ECDH key breaks the
confidentiality of JWE envelopes addressed to it; it does NOT expose the wallet signing key.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.track_d.oracle import EcdhOracle
from lab.track_d.target import DTarget


def _read_d(truth_dir: Path) -> int:
    return int((truth_dir / "private_key").read_text())


def _run(profile: str, validate: bool, runs_root: Path, truth_root: Path, *, seed, budget, max_queries) -> dict:
    """`validate` comes from deploy/profiles/<profile>.yaml (receiver.validate_point), never from the caller's mood."""
    cfg = RunConfig("D", profile, "synthetic", "toy-p256-shaped", seed, 1, budget, "lab.track_d.solver.solve_d")
    res = run_oracle_experiment(cfg, DTarget(), lambda td: EcdhOracle(_read_d(td), validate=validate),
                                evaluate_key_recovery, runs_root=runs_root, truth_root=truth_root, max_queries=max_queries)
    cand = json.loads((res.run_dir / "candidate.json").read_text())
    metrics = json.loads((res.run_dir / "metrics.json").read_text())
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    return {
        "run_id": res.run_id,
        "run_dir": str(res.run_dir),
        "status": res.status,
        "outcome": ev["outcome"],
        "oracle_queries": metrics["oracle_queries"],
        "residues_recovered": cand["metrics"]["candidates"],
        "ambiguous": cand["detail"]["ambiguous"],
    }


def _out_dir(runs_root: Path) -> Path:
    from lab.common.paths import new_run_dir

    return new_run_dir(runs_root / "track-d")


def run_side(profile: str, runs_root: Path, truth_root: Path, *, seed: int, budget: float, max_queries: int) -> dict:
    """One receiver configuration only (Proposal 7.10: mỗi lần thử chỉ bật lỗi liên quan).
    profile=D_missing_validation → no point validation; profile=fixed → validates before d·P."""
    from lab.common.faults import load_profile

    validate = load_profile(profile).receiver.validate_point
    side = _run(profile, validate, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    side["receiver"] = f"point-validation={'on' if validate else 'off'}"
    side["breaks"] = "confidentiality_envelope"
    side["not"] = "wallet_authorization"
    out_dir = _out_dir(runs_root)
    (out_dir / "comparison.json").write_text(json.dumps({profile: side}, indent=2) + "\n")
    side["run_dir"] = str(out_dir)
    return side


def compare(runs_root: Path, truth_root: Path, *, seed: int, budget: float, max_queries: int) -> dict:
    faulty = _run("D_missing_validation", False, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    fixed = _run("fixed", True, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    out = {
        "D_missing_validation": faulty,
        "fixed": fixed,
        "impact": {"breaks": "confidentiality_envelope", "not": "wallet_authorization"},
    }
    out_dir = _out_dir(runs_root)
    (out_dir / "comparison.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def sweep_q(budgets: list[int], seeds: list[int], runs_root: Path, truth_root: Path) -> list[dict]:
    """Success rate of the invalid-curve attack on the VULNERABLE receiver as the oracle-query budget Q varies."""
    from lab.track_e.experiments.run_e import sweep_rows

    def trial(q: int, seed: int) -> bool:
        side = _run("D_missing_validation", False, runs_root, truth_root, seed=seed, budget=120.0, max_queries=q)
        return side["outcome"] == "recovered"

    rows = sweep_rows(budgets, trial, seeds, "Q")
    out_dir = _out_dir(runs_root)
    (out_dir / "sweep_q.json").write_text(json.dumps({"seeds": seeds, "rows": rows}, indent=2) + "\n")
    return rows


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(compare(REPO_ROOT / "runs", REPO_ROOT / "runtime" / "truth", seed=1, budget=60.0, max_queries=100000))
