"""Track F F02 collector: compile the native probe and run it to gather D6 timing traces.

The probe does all timing in C (no Python/HTTP/IO in the measured region); the collector only
compiles it, runs it with a class-label bit string, and parses the JSONL traces. Timer unit is ns.
"""

import json
import subprocess
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.track_f.environment import calibrated_timer, compiler_command, set_calibrated_timer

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
    subprocess.run(compiler_command().split() + ["-O2", "-o", str(out), str(src)], check=True, capture_output=True,
                   timeout=300)
    return out


def collect(target: str, scale: int, trials: int, bits: str, binary: Path | None = None) -> list[dict]:
    target = probe_target(target)  # also accepts the profile build name "fixed"
    assert set(bits) <= {"0", "1"} and bits
    exe = binary or compile_probe()
    # The traces below are taken with this binary's clock: analyse them with its own calibration.
    cal = calibrated_timer(exe)
    if cal:
        set_calibrated_timer(cal)
    proc = subprocess.run([str(exe), target, str(scale), str(trials), bits], check=True, capture_output=True,
                          text=True, timeout=1800)
    rows = []
    for line in proc.stdout.splitlines():
        r = json.loads(line)
        r.update({"timer_unit": "ns", "target": target, "scale": scale})
        rows.append(r)
    return rows


def collect_openssl_record(stats: dict | None = None, host: dict | None = None, iters: int = 3000) -> dict:
    """One labelled record: ECDSA-sign timing on the vulnerable (3.0.15) vs patched (3.0.16) OpenSSL.

    DETECTION LEVEL, NOT RDTSC: the counter is the host's coarse one (ARM `cntvct_el0` / clock_gettime),
    and no key is extracted. `stats` may be injected (tests); otherwise both builds are measured live.
    """
    from lab.track_f import openssl_adapter
    from lab.track_f.environment import describe_timing_host

    stats = stats or openssl_adapter.measure_both(iters=iters)
    host = host or describe_timing_host()
    counter = stats["vuln"]["counter"]
    return {
        "cve": "CVE-2024-13176",
        "level": "detection",
        "not_rdtsc": True,
        "counter_source": counter,
        "counter_hz": stats["vuln"]["counter_hz"],
        "host": host["host"],
        "host_suitable_for_cve_timing": bool(host["host_suitable_for_cve_timing"]),
        "key_extraction_attempted": False,
        "key_recovered": False,
        "builds": stats,
        "difference": openssl_adapter.detect_difference(stats),
        "limitations": "coarse non-cycle counter, no core pinning/turbo control; a difference here is a "
        "detection-level signal, not an RDTSC measurement and not a key recovery",
    }
