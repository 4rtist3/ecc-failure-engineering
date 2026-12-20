"""Task 5 — interactive oracle_runner plumbing (query count, budget, transcript, isolation)."""

import json
import os
import time

import pytest

from lab.common.oracle_runner import CLOSED, _read_line, run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.fakes.d_probe_target import DProbeTarget
from lab.tests.secret_scan import published_secret_hits, solver_surface
from lab.track_d.oracle import EcdhOracle
from lab.track_d.target import DTarget

# Fields the broker may ever write to the public transcript — a leak would need another one.
_TRANSCRIPT_KEYS = {"type", "point", "guess", "accept", "served"}


def _cfg(budget=30.0):
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.tests.fakes.solver_oracle_probe")


def _real_cfg(budget=60.0):
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.track_d.solver.solve_d")


def _oracle(truth_dir):
    d = int((truth_dir / "private_key").read_text())
    return EcdhOracle(d, validate=False)


def test_oracle_runner_counts_queries_and_logs_transcript(tmp_path):
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    tr = (res.run_dir / "oracle_transcript.jsonl").read_text().splitlines()
    assert any(json.loads(l).get("type") == "oracle_query" for l in tr)
    assert json.loads((res.run_dir / "metrics.json").read_text())["oracle_queries"] > 0


def test_oracle_runner_enforces_query_budget(tmp_path):
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=5)
    assert res.status in {"completed", "failed"}
    assert json.loads((res.run_dir / "metrics.json").read_text())["oracle_queries"] <= 5


def test_broker_transcript_carries_only_accept_reject(tmp_path):
    # Run the REAL solver (it recovers d), then prove the broker's public transcript carries no
    # field that could hold the scalar — a leak would require a key outside the allowlist. This is
    # structural, so it catches a leak and never flakes on a coincidental digit match.
    res = run_oracle_experiment(_real_cfg(), DTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    assert res.outcome == "recovered"  # the real recovery path actually ran
    for line in (res.run_dir / "oracle_transcript.jsonl").read_text().splitlines():
        obj = json.loads(line)
        assert set(obj) <= _TRANSCRIPT_KEYS
        assert isinstance(obj.get("accept", False), bool)


def test_recovered_key_appears_only_in_candidate(tmp_path):
    # With the real solver, d is recovered into candidate.json (legitimate output). It must not
    # appear in the broker/runner-written public artifacts.
    #
    # The old version looked for d as a RAW SUBSTRING of three artifacts, so a short key whose digits sat
    # inside an unrelated number turned it red on its own — 1 failure in 300 runs, the key being a
    # substring of the date in the run_id (measured in
    # docs/report/verification/secret-scan-coincidence-w14-2026-12-20.txt). This version pins the shape of
    # every runner-written cell and scans the solver's surface token by token; the numbers the artifacts
    # legitimately carry (n_bits, the query count, the pinned-order count) are the only values a key may
    # coincide with, and the query count is pinned to the published input so a solver cannot pad it.
    res = run_oracle_experiment(_real_cfg(), DTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    d = (tmp_path / "truth" / res.run_dir.name / "private_key").read_text().strip()
    assert published_secret_hits((res.run_dir / "candidate.json").read_text(), int(d)) == [d]  # recovered

    # These runner/evaluator artifacts carry status, metadata and a fingerprint hash — never d.
    # (The transcript carries attacker points/guesses and is checked structurally above.)
    m = json.loads((res.run_dir / "metrics.json").read_text())
    assert set(m) == {"status_history", "oracle_queries", "n_bits", "solver_seconds", "solver"}
    assert m["status_history"] == ["created", "preparing", "running", "evaluating", "completed"]
    assert m["n_bits"] == 16
    assert set(m["solver"]) == {"candidates"} and isinstance(m["solver"]["candidates"], int)
    transcript = (res.run_dir / "oracle_transcript.jsonl").read_text().splitlines()
    points = json.loads((res.run_dir / "points.json").read_text())["points"]
    assert m["oracle_queries"] == len(transcript) == sum(int(p["order"]) for p in points) > 0
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    assert ev == {"outcome": "recovered", "verified": True,
                  "detail": {"check": "dG == Q and fingerprint match", "curve": "toy-p256-shaped"}}

    surface = solver_surface(res.run_dir, m)
    hits = published_secret_hits(surface, int(d))
    allowed = {str(m["n_bits"]), str(m["oracle_queries"]), *(str(v) for v in m["solver"].values())}
    assert set(hits) <= allowed, (res.run_id, d, hits)
    if d not in allowed:
        # … and the assertion really would fire on a published key: the same surface, one leaked row.
        leaked = surface + f"\n| leaked | {d} |"
        assert not set(published_secret_hits(leaked, int(d))) <= allowed, (res.run_id, d)


def test_truth_dir_is_private_and_run_completes(tmp_path):
    # Read-isolation is the inherited env-scrub model (truth-isolation.md): the solver gets no path
    # to truth_dir in its inputs and the dir is 0700. This is not a sandbox against a hostile same-
    # user process; tamper detection and the transcript structure above are the enforced guards.
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    assert res.status == "completed"
    assert (tmp_path / "truth" / res.run_dir.name).stat().st_mode & 0o777 == 0o700


# --- tamper detection: the oracle runner must notice a forged truth on EVERY solver exit path ---

def _cheat_cfg(budget=30.0):
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget,
                     "lab.tests.fakes.solver_oracle_cheat")


def _assert_reported_as_tampering(res) -> None:
    assert res.status == "failed", res.status
    assert res.outcome == "inconclusive"  # nothing was evaluated
    detail = json.loads((res.run_dir / "evaluation.json").read_text())["detail"]
    assert detail["reason"] == "inputs modified by solver", detail
    assert "truth:key_fingerprint" in detail["files"], detail
    assert "truth:public_key.json" in detail["files"], detail


def test_a_solver_that_forges_the_truth_is_reported_as_tampering(tmp_path):
    """The oracle path had no cheating solver at all: `run_experiment` was covered by
    `solver_cheat`/`solver_cheat_truth`, the broker by nothing."""
    res = run_oracle_experiment(_cheat_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=100000)
    _assert_reported_as_tampering(res)


# Same forgery as `lab.tests.fakes.solver_oracle_cheat`, then a non-zero exit / a hang: the tamper check
# used to sit in the `else` branch (only a solver that exited 0), so these two were recorded as
# "solver exit 3" / "solver timed_out" and the evidence never named the file that was rewritten.
TAMPER_THEN_CRASH = '''\
import argparse, sys
from pathlib import Path
from lab.tests.fakes.solver_oracle_cheat import tamper

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out", required=True)
args = ap.parse_args()
tamper(Path(args.input))
sys.exit(3)
'''

TAMPER_THEN_HANG = TAMPER_THEN_CRASH.replace("sys.exit(3)", "import time; time.sleep(120)")


def _run_fake_module(tmp_path, monkeypatch, source: str, budget: float):
    """One oracle experiment against a solver module written into `tmp_path` (never into the repo)."""
    (tmp_path / "fake_solver.py").write_text(source)
    import lab.common.oracle_runner as runner

    base = runner.solver_env()
    monkeypatch.setattr(runner, "solver_env",
                        lambda: {**base, "PYTHONPATH": f"{tmp_path}{os.pathsep}{base['PYTHONPATH']}"})
    cfg = RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, budget, "fake_solver")
    return run_oracle_experiment(cfg, DProbeTarget(), _oracle, evaluate_key_recovery,
                                 runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=10)


def test_tampering_is_reported_even_when_the_solver_exits_non_zero(tmp_path, monkeypatch):
    res = _run_fake_module(tmp_path, monkeypatch, TAMPER_THEN_CRASH, 30.0)
    _assert_reported_as_tampering(res)


def test_tampering_is_reported_even_when_the_solver_times_out(tmp_path, monkeypatch):
    """The budget is spent while the solver hangs: the run is still `failed` on the evidence of the
    rewrite, not `timed_out` — the timeout does not excuse (or hide) the forgery."""
    res = _run_fake_module(tmp_path, monkeypatch, TAMPER_THEN_HANG, 3.0)
    _assert_reported_as_tampering(res)
    assert "timed_out" not in json.loads((res.run_dir / "metrics.json").read_text())["status_history"]


# --- the broker's line reader (raw fd + own buffer, never a BufferedReader under select) ---

def _pipe_with(data: bytes):
    r, w = os.pipe()
    if data:
        os.write(w, data)
    return r, w


def test_read_line_serves_every_line_of_a_single_chunk():
    """`select` reports the FD, not a buffered reader: two lines arriving in one read must both be
    served, in order, or a healthy solver is killed as `timed_out`."""
    r, w = _pipe_with(b'{"a": 1}\n{"b": 2}\n')
    try:
        buf, deadline = bytearray(), time.monotonic() + 5
        assert _read_line(r, buf, deadline) == b'{"a": 1}'
        assert _read_line(r, buf, deadline) == b'{"b": 2}'
        assert bytes(buf) == b""
    finally:
        os.close(r)
        os.close(w)


def test_read_line_assembles_a_line_split_across_writes():
    r, w = _pipe_with(b'{"a": ')
    try:
        os.write(w, b'1}\n')
        assert _read_line(r, bytearray(), time.monotonic() + 5) == b'{"a": 1}'
    finally:
        os.close(r)
        os.close(w)


def test_read_line_hands_back_a_partial_line_once_at_eof():
    """A solver that dies mid-write must not be mistaken for a full line, and must not be re-served."""
    r, w = _pipe_with(b'{"partial": true}')
    try:
        buf, deadline = bytearray(), time.monotonic() + 5
        os.close(w)
        w = -1
        assert _read_line(r, buf, deadline) == b'{"partial": true}'
        assert _read_line(r, buf, deadline) is CLOSED  # end of channel: the broker stops instead of looping
    finally:
        os.close(r)
        if w >= 0:
            os.close(w)


def test_read_line_keeps_an_empty_line_distinct_from_the_end_of_the_channel():
    """A blank line is something the solver SENT. Read as EOF it ended the session quietly, so a solver that
    then exited 0 with a candidate file was evaluated as a complete run."""
    r, w = _pipe_with(b"\n")
    try:
        buf, deadline = bytearray(), time.monotonic() + 5
        assert _read_line(r, buf, deadline) == b""  # an empty line, not the end of the channel
        os.close(w)
        w = -1
        assert _read_line(r, buf, deadline) is CLOSED
    finally:
        os.close(r)
        if w >= 0:
            os.close(w)


def test_read_line_spends_the_budget_even_when_a_line_is_already_buffered():
    """Lines that arrived in one read must not be served past the deadline: the enforced budget is the
    recorded `budget_seconds`, not "budget + whatever was already in the buffer"."""
    r, w = _pipe_with(b"")
    try:
        buf = bytearray(b'{"a": 1}\n{"b": 2}\n')  # what one os.read() left in the broker's buffer
        assert _read_line(r, buf, time.monotonic() - 1) is None
        assert bytes(buf) == b'{"a": 1}\n{"b": 2}\n'  # nothing was consumed
        assert _read_line(r, buf, time.monotonic() + 5) == b'{"a": 1}'  # inside the budget it is served
    finally:
        os.close(r)
        os.close(w)


def test_read_line_returns_none_when_the_budget_is_spent():
    r, w = _pipe_with(b"")
    try:
        t0 = time.monotonic()
        assert _read_line(r, bytearray(), time.monotonic() + 0.2) is None
        assert 0.1 < time.monotonic() - t0 < 5  # it waited, and it did not wait past the deadline
    finally:
        os.close(r)
        os.close(w)


def _open_pipes() -> int:
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            n += os.readlink(f"/proc/self/fd/{fd}").startswith("pipe:")
        except OSError:
            pass
    return n


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc to count pipe fds")
def test_solver_spawn_failure_leaks_no_pipe_fd(tmp_path, monkeypatch):
    """If the solver cannot be spawned nothing owns the four pipe fds: they must be closed."""
    import lab.common.oracle_runner as m

    def boom(*_a, **_k):
        raise OSError("no solver here")

    monkeypatch.setattr(m, "_spawn_solver", boom)
    before = _open_pipes()
    res = run_oracle_experiment(_cfg(), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth",
                                max_queries=10)
    assert res.status == "failed"
    assert _open_pipes() == before
