"""Regression tests for findings of the M1 final review (C1, I1)."""
import json
import stat
from types import SimpleNamespace

from lab.baselines.ecdlp.target import EcdlpToyTarget
from lab.common.manifest import verify_manifest
from lab.common.runner import RunConfig, run_experiment
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.secret_scan import published_secret_hits, solver_surface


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


def _published_shape(res) -> dict:
    """Every cell the runner writes for the metrics-abuse solver, pinned to what the runner writes."""
    m = json.loads((res.run_dir / "metrics.json").read_text())
    assert set(m) == {"status_history", "n_bits", "solver_seconds", "solver"}
    assert m["status_history"] == ["created", "preparing", "running", "evaluating", "completed"]
    assert m["n_bits"] == 16
    assert isinstance(m["solver_seconds"], float) and m["solver_seconds"] > 0.0001
    assert m["solver"] == {"group_ops": 5}  # the one allowlisted number the fake wrote is the one that survives
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev == {"outcome": "not_recovered", "verified": False,
                  "detail": {"reason": "solver reported no candidate"}}
    assert (res.status, res.outcome) == ("completed", "not_recovered")
    for name in ("metrics.json", "evaluation.json", "report.md"):
        text = (res.run_dir / name).read_text()
        for dropped in ("leak", "candidates", "lattice_dim"):
            assert dropped not in text, (name, dropped)
    return m


def test_solver_metrics_allowlisted_and_namespaced(tmp_path, monkeypatch):
    """The solver's metrics are allowlisted and namespaced, and no artifact the runner writes carries the key.

    The old version looked for the key as a RAW SUBSTRING of three artifacts, so it went red on its own
    whenever the digits of a short key sat inside an unrelated number — 2 failures in 300 runs, then 0 in
    1 000 more, both in `docs/report/verification/secret-scan-coincidence-w14-2026-12-20.txt`; the rate
    follows the digits of the run_id, so it moves with the wall clock. This version pins the shape of
    every runner-written cell and scans the surface a solver can influence token by token
    (`lab/tests/secret_scan.py`), so only a key that is really published can turn it red.

    Four sub-runs, one per key: the OS CSPRNG key the review asked for, then 5, 16 and 31337 forced through
    the target's CSPRNG. 5 and 16 are exactly the two numbers the artifacts legitimately carry
    (`group_ops`, `n_bits`) — the keys the raw scan could never survive — and 31337 appears nowhere.
    """
    for key in (None, 5, 16, 31337):
        if key is not None:
            monkeypatch.setattr("lab.baselines.ecdlp.target.secrets",
                                SimpleNamespace(randbelow=lambda n, key=key: key - 1))
        try:
            res = _run(tmp_path, "lab.tests.fakes.solver_metrics_abuse")
        finally:
            monkeypatch.undo()
        m = _published_shape(res)
        truth = (tmp_path / "truth" / res.run_id / "private_key").read_text().strip()
        if key is not None:
            assert truth == str(key), (key, truth)
        # The solver really did try to publish the key, and the scan does see a published key …
        assert published_secret_hits((res.run_dir / "candidate.json").read_text(), int(truth)) == [truth]
        # … while nothing the runner wrote carries it, beyond a value the runner itself wrote.
        surface = solver_surface(res.run_dir, m)
        hits = published_secret_hits(surface, int(truth))
        allowed = {str(m["n_bits"]), *(str(v) for v in m["solver"].values())}
        assert set(hits) <= allowed, (res.run_id, truth, hits)
        if truth not in allowed:
            # … and the assertion really would fire on a published key: the same surface, one leaked row.
            # A key that equals a number the runner publishes is the one shape no scan can call a leak.
            leaked = surface + f"\n| leaked | {truth} |"
            assert not set(published_secret_hits(leaked, int(truth))) <= allowed, (res.run_id, truth)
