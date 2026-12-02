"""Task 4 — Track E HNP solver via the one-shot runner."""

import json

from lab.common.runner import RunConfig, run_experiment
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.track_e.generator.target import EcdsaNonceTarget


def _run(profile, bits, count, tmp_path, budget=60.0):
    cfg = RunConfig("E", profile, "synthetic", "toy32", 1, count, budget,
                    "lab.track_e.solver.solve_e", {"zero_msb_bits": bits})
    return run_experiment(cfg, EcdsaNonceTarget(profile), evaluate_key_recovery,
                          runs_root=tmp_path / "runs", truth_root=tmp_path / "truth")


def test_solver_recovers_biased_via_runner(tmp_path):
    res = _run("biased", 8, 20, tmp_path)
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev["outcome"] == "recovered" and ev["verified"] is True
    assert json.loads((res.run_dir / "metrics.json").read_text())["solver"]["lattice_dim"] == 22


def test_solver_not_recovered_on_secure_control(tmp_path):
    # Secure control: nonces are full-entropy, but the attacker still assumes an 8-bit MSB bias.
    # The lattice is built on a false bound, so the key is not recovered.
    res = _run("secure", 8, 20, tmp_path, budget=30.0)
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev["outcome"] in {"not_recovered", "inconclusive"}
