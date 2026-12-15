"""Track F F02 collector: compile the native probe and run it to gather D6 timing traces.

The probe does all timing in C (no Python/HTTP/IO in the measured region); the collector only
compiles it, runs it with a class-label bit string, and parses the JSONL traces. Timer unit is ns.
"""

import json
import subprocess
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.track_f.environment import calibrated_timer, compiler_command, set_calibrated_timer

PROBE_TARGETS = ("vuln", "ct")

PROBE_SRC = Path(__file__).resolve().parent / "probe" / "probe.c"
PROBE_BIN = REPO_ROOT / "runtime" / "track_f" / "probe"


# profile `timing.build` (deploy/profiles/<profile>.yaml) → native probe target.
# `vuln` does bit-dependent work (leaks); `fixed` is the constant-time build, probe target `ct`.
BUILD_TO_TARGET = {"vuln": "vuln", "fixed": "ct"}


def probe_target(build: str) -> str:
    """Probe target for a profile build name. Existing callers may pass the target itself
    (`ct`/`vuln`). Anything else is a programming error, never a silent default."""
    try:
        return BUILD_TO_TARGET[build]
    except KeyError:
        if build in BUILD_TO_TARGET.values():
            return build
        raise ValueError(f"timing.build must be 'vuln' or 'fixed', got {build!r}") from None


def compile_probe(src: Path = PROBE_SRC, out: Path = PROBE_BIN) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(compiler_command().split() + ["-O2", "-o", str(out), str(src)], check=True, capture_output=True)
    return out


def collect(target: str, scale: int, trials: int, bits: str, binary: Path | None = None) -> list[dict]:
    target = probe_target(target)  # also accepts the profile build name "fixed"
    assert set(bits) <= {"0", "1"} and bits
    exe = binary or compile_probe()
    # The traces below are taken with this binary's clock: analyse them with its own calibration.
    cal = calibrated_timer(exe)
    if cal:
        set_calibrated_timer(cal)
    proc = subprocess.run([str(exe), target, str(scale), str(trials), bits], check=True, capture_output=True, text=True)
    rows = []
    for line in proc.stdout.splitlines():
        r = json.loads(line)
        r.update({"timer_unit": "ns", "target": target, "scale": scale})
        rows.append(r)
    return rows
