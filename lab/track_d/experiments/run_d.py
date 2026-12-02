"""Track D D05: run the same input/budget against the vulnerable and fixed receivers and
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
    cfg = RunConfig("D", profile, "synthetic", "toy-p256-shaped", seed, 1, budget, "lab.track_d.solver.solve_d")
    res = run_oracle_experiment(cfg, DTarget(), lambda td: EcdhOracle(_read_d(td), validate=validate),
                                evaluate_key_recovery, runs_root=runs_root, truth_root=truth_root, max_queries=max_queries)
    cand = json.loads((res.run_dir / "candidate.json").read_text())
    metrics = json.loads((res.run_dir / "metrics.json").read_text())
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    return {
        "run_id": res.run_id,
        "outcome": ev["outcome"],
        "oracle_queries": metrics["oracle_queries"],
        "residues_recovered": cand["metrics"]["candidates"],
        "ambiguous": cand["detail"]["ambiguous"],
    }


def compare(runs_root: Path, truth_root: Path, *, seed: int, budget: float, max_queries: int) -> dict:
    vulnerable = _run("vulnerable", False, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    fixed = _run("fixed", True, runs_root, truth_root, seed=seed, budget=budget, max_queries=max_queries)
    out = {
        "vulnerable": vulnerable,
        "fixed": fixed,
        "impact": {"breaks": "confidentiality_envelope", "not": "wallet_authorization"},
    }
    out_dir = runs_root / "track-d" / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "comparison.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(compare(REPO_ROOT / "runs", REPO_ROOT / "runtime" / "truth", seed=1, budget=60.0, max_queries=100000))
