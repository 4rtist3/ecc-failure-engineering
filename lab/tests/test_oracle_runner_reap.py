"""The oracle broker must not leave its solver subprocess behind when the broker itself fails.

A request line the broker cannot parse (or an oracle that raises) used to propagate straight out of
`run_oracle_experiment` while the solver was still running: nothing killed or reaped it, so it kept the
oracle pipes open and outlived the run. `os.kill(pid, 0)` succeeds for a ZOMBIE too, so asserting that it
raises `ProcessLookupError` pins both halves of the fix — killed AND waited for.
"""

import os
import signal

import pytest

from lab.common.oracle_runner import run_oracle_experiment
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.tests.fakes.d_probe_target import DProbeTarget
from lab.track_d.oracle import EcdhOracle

# Records its pid in the run dir, sends one line the broker cannot parse, then stays alive.
LEAKY_SOLVER = '''\
import argparse, os, time
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out", required=True)
args = ap.parse_args()
Path(args.input, "solver.pid").write_text(str(os.getpid()))
os.write(int(os.environ["LAB_ORACLE_REQ_FD"]), b"not json\\n")
time.sleep(120)
'''

# Same, but it exits at once: the reap path must stay idempotent when the child is already gone.
EXITING_SOLVER = LEAKY_SOLVER.replace("time.sleep(120)\n", "")

# Serves two real queries, reads their two answers, then sends a line the broker cannot parse. The run fails —
# and must still record what it measured: a broker error used to leave `oracle_queries` at its initial 0 and
# `solver_seconds` unwritten, so the manifest of a failed run understated the oracle traffic it actually served.
COUNTING_SOLVER = '''\
import argparse, json, os
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out", required=True)
args = ap.parse_args()
Path(args.input, "solver.pid").write_text(str(os.getpid()))
req, resp = int(os.environ["LAB_ORACLE_REQ_FD"]), int(os.environ["LAB_ORACLE_RESP_FD"])
p = json.loads((Path(args.input) / "points.json").read_text())["points"][0]
for _ in range(2):
    os.write(req, (json.dumps({"point": [p["x"], p["y"]], "guess": 1}) + "\\n").encode())
    os.read(resp, 4096)
os.write(req, b"not json\\n")
'''

# Sends a BLANK line — a protocol violation, not a clean end — then exits 0 with a candidate file, which is
# what makes the difference visible: treated as EOF, the session ends quietly and the run is evaluated as
# complete; treated as a request line, the broker fails loudly and no verdict is written.
BLANK_LINE_SOLVER = '''\
import argparse, json, os
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--input", required=True)
ap.add_argument("--out", required=True)
args = ap.parse_args()
Path(args.input, "solver.pid").write_text(str(os.getpid()))
os.write(int(os.environ["LAB_ORACLE_REQ_FD"]), b"\\n")
Path(args.out).write_text(json.dumps({"d": "1"}))
'''


def _cfg(module: str) -> RunConfig:
    return RunConfig("D", "D_missing_validation", "synthetic", "toy-p256-shaped", 1, 1, 30.0, module)


def _oracle(truth_dir):
    return EcdhOracle(int((truth_dir / "private_key").read_text()), validate=False)


def _alive(pid: int) -> bool:
    """True while the pid exists — a zombie counts, it is still an unwaited child."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _run_with_fake_solver(tmp_path, monkeypatch, source: str):
    """One oracle experiment against a fake solver module -> (result, pid of the solver process)."""
    (tmp_path / "fake_solver.py").write_text(source)
    import lab.common.oracle_runner as runner

    base = runner.solver_env()
    monkeypatch.setattr(runner, "solver_env",
                        lambda: {**base, "PYTHONPATH": f"{tmp_path}{os.pathsep}{base['PYTHONPATH']}"})
    res = run_oracle_experiment(_cfg("fake_solver"), DProbeTarget(), _oracle, evaluate_key_recovery,
                                runs_root=tmp_path / "runs", truth_root=tmp_path / "truth", max_queries=10)
    return res, int((res.run_dir / "solver.pid").read_text())


def _kill_if_alive(pid: int) -> None:
    if _alive(pid):
        os.kill(pid, signal.SIGKILL)


def test_broker_error_does_not_leave_the_solver_running(tmp_path, monkeypatch):
    res, pid = _run_with_fake_solver(tmp_path, monkeypatch, LEAKY_SOLVER)
    try:
        assert res.status == "failed"  # the broker error is recorded, not swallowed
        assert "[oracle_runner]" in (res.run_dir / "stderr.log").read_text()
        assert not _alive(pid), f"solver pid {pid} survived the broker error (killed but not reaped counts as alive)"
    finally:
        _kill_if_alive(pid)


def test_broker_error_reaps_a_solver_that_had_already_exited(tmp_path, monkeypatch):
    """kill() + wait() must be idempotent: a solver that died on its own must not turn the broker error into a
    second one (Popen.kill() polls first and returns once the child is reaped; wait() then returns the status)."""
    res, pid = _run_with_fake_solver(tmp_path, monkeypatch, EXITING_SOLVER)
    try:
        assert res.status == "failed"
        assert not _alive(pid), f"solver pid {pid} was left as a zombie"
    finally:
        _kill_if_alive(pid)


def _open_pipes() -> int:
    n = 0
    for fd in os.listdir("/proc/self/fd"):
        try:
            n += os.readlink(f"/proc/self/fd/{fd}").startswith("pipe:")
        except OSError:
            pass
    return n


@pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc to count pipe fds")
def test_broker_error_leaks_no_pipe_fd(tmp_path, monkeypatch):
    """The broker's own pipes are closed on the error path too, not only on the clean one."""
    before = _open_pipes()
    res, pid = _run_with_fake_solver(tmp_path, monkeypatch, LEAKY_SOLVER)
    try:
        assert res.status == "failed"
        assert _open_pipes() == before
    finally:
        _kill_if_alive(pid)


def test_a_blank_line_is_a_protocol_error_not_a_clean_end(tmp_path, monkeypatch):
    """A blank line used to be indistinguishable from EOF: the broker ended the session quietly and this
    solver (exit 0, candidate file written) was then evaluated as a complete run."""
    res, pid = _run_with_fake_solver(tmp_path, monkeypatch, BLANK_LINE_SOLVER)
    try:
        assert res.status == "failed"
        assert res.outcome == "inconclusive"  # nothing was evaluated
        assert "[oracle_runner]" in (res.run_dir / "stderr.log").read_text()
    finally:
        _kill_if_alive(pid)


def test_a_failed_run_still_records_the_queries_it_served(tmp_path, monkeypatch):
    """The counters are written on the error path too: a run that served N queries before a protocol error must
    not record `oracle_queries: 0` and no `solver_seconds`."""
    import json

    res, pid = _run_with_fake_solver(tmp_path, monkeypatch, COUNTING_SOLVER)
    try:
        assert res.status == "failed"
        metrics = json.loads((res.run_dir / "metrics.json").read_text())
        assert metrics["oracle_queries"] == 2
        assert isinstance(metrics["solver_seconds"], float) and metrics["solver_seconds"] >= 0
    finally:
        _kill_if_alive(pid)
