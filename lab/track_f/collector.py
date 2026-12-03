"""Track F F02 collector: compile the native probe and run it to gather D6 timing traces.

The probe does all timing in C (no Python/HTTP/IO in the measured region); the collector only
compiles it, runs it with a class-label bit string, and parses the JSONL traces. Timer unit is ns.
"""

import json
import subprocess
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.track_f.environment import timer_info

PROBE_SRC = Path(__file__).resolve().parent / "probe" / "probe.c"
PROBE_BIN = REPO_ROOT / "runtime" / "track_f" / "probe"


def compile_probe(src: Path = PROBE_SRC, out: Path = PROBE_BIN) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["clang", "-O2", "-o", str(out), str(src)], check=True, capture_output=True)
    return out


def collect(target: str, scale: int, trials: int, bits: str, binary: Path | None = None) -> list[dict]:
    assert target in {"vuln", "ct"}
    assert set(bits) <= {"0", "1"} and bits
    exe = binary or compile_probe()
    proc = subprocess.run([str(exe), target, str(scale), str(trials), bits], check=True, capture_output=True, text=True)
    unit = timer_info()
    rows = []
    for line in proc.stdout.splitlines():
        r = json.loads(line)
        r.update({"timer_unit": "ns", "target": target, "scale": scale})
        rows.append(r)
    return rows
