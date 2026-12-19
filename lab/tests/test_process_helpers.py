"""scripts/lib/process.sh — stopping a service must stop the program, not just the launcher.

Regression: scripts/backend/smoke.sh recorded the PID of `npx`, but the service is a grandchild
(npx -> tsx -> node). `kill $pid` left api/indexer/relayer running after "SMOKE OK": the stale
relayer kept the database-wide advisory lock and made `OPS10_second_relayer_cannot_acquire_lock`
fail at random in the NEXT backend test run.
"""

import os
import subprocess
import time

import pytest

from lab.common.environment import REPO_ROOT

LIB = REPO_ROOT / "scripts" / "lib" / "process.sh"
pytestmark = pytest.mark.skipif(os.name != "posix", reason="pgrep/kill")


def _spawn_tree() -> tuple[subprocess.Popen, list[int]]:
    """launcher -> shell -> sleep, sleep  (three generations, like npx -> tsx -> node)."""
    root = subprocess.Popen(["bash", "-c", 'bash -c "sleep 60 & sleep 60 & wait" & wait'])
    # poll until all three generations exist instead of sleeping a fixed time: a loaded runner is slower
    # than any delay chosen here, and a fixed sleep is exactly how this test used to flake
    deadline = time.monotonic() + 10
    family: list[int] = []
    while time.monotonic() < deadline:
        kids = subprocess.run(["pgrep", "-P", str(root.pid)], capture_output=True, text=True).stdout.split()
        leaves = [int(x) for k in kids
                  for x in subprocess.run(["pgrep", "-P", k], capture_output=True, text=True).stdout.split()]
        family = [int(k) for k in kids] + leaves
        if len(family) >= 3:
            break
        time.sleep(0.05)
    assert len(family) >= 3, f"the three-generation tree never appeared (saw {family})"
    return root, family


def _alive(pid: int) -> bool:
    return subprocess.run(["kill", "-0", str(pid)], capture_output=True).returncode == 0


@pytest.fixture
def lib(tmp_path):
    def run(fn: str, pid: int) -> None:
        subprocess.run(["bash", "-c", f'. "{LIB}"; {fn} {pid}'], check=True, capture_output=True, timeout=30)
    return run


def test_killing_only_the_launcher_leaves_the_program_running(lib):
    """The bug itself, stated as a fact about the OS: `kill <launcher pid>` is not enough."""
    root, family = _spawn_tree()
    try:
        subprocess.run(["kill", str(root.pid)], capture_output=True)
        root.wait(timeout=10)  # the launcher is really gone (and reaped) — no fixed sleep to race with
        assert any(_alive(p) for p in family), "if this fails the OS reaped the children and the regression test is moot"
    finally:
        for p in family:
            subprocess.run(["kill", "-9", str(p)], capture_output=True)
        if root.poll() is None:
            subprocess.run(["kill", "-9", str(root.pid)], capture_output=True)


def test_stop_tree_ends_every_generation(lib):
    root, family = _spawn_tree()
    t0 = time.monotonic()
    lib("stop_tree", root.pid)
    elapsed = time.monotonic() - t0
    # the launcher is OUR child: until we wait() it is a zombie, which `kill -0` still reports as alive
    assert root.wait(timeout=10) is not None
    assert not [p for p in family if _alive(p)], "a child survived: stale service keeps port/lock"
    assert elapsed < 3, "a stopped tree must not sit out the whole timeout"


def test_stop_tree_is_safe_on_an_already_exited_pid(lib):
    dead = subprocess.Popen(["true"]); dead.wait()
    lib("stop_tree", dead.pid)  # must not raise, must not kill anything else


def test_smoke_script_uses_the_tree_stop():
    """The script must go through stop_tree — a plain `kill "$p"` is the regression."""
    s = (REPO_ROOT / "scripts" / "backend" / "smoke.sh").read_text()
    assert "process.sh" in s and "stop_tree" in s
    assert 'kill "$p" 2>/dev/null' not in s
