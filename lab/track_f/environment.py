"""Track F F01: standardize the timing host and calibrate the timer.

On Apple Silicon macOS the timer is mach_absolute_time; one tick = timebase.numer/denom ns
(125/3 ≈ 41.67 ns on M1). This host is NOT suitable for faithful CVE timing measurement
(the proposal wants Linux x86_64 with core pinning / turbo off); we record that explicitly and
run the full methodology on synthetic controls instead. Ticks are always converted to ns.
"""

import ctypes
import platform
import subprocess


class _MachTimebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


def timer_info() -> dict:
    tb = _MachTimebase()
    libc = ctypes.CDLL(None)
    libc.mach_timebase_info(ctypes.byref(tb))
    return {
        "timer": "mach_absolute_time",
        "timebase_numer": tb.numer,
        "timebase_denom": tb.denom,
        "resolution_ns": tb.numer / tb.denom,
    }


def _compiler() -> str:
    try:
        return subprocess.run(["clang", "--version"], capture_output=True, text=True, timeout=10).stdout.splitlines()[0]
    except Exception:
        return "unknown"


def describe_timing_host() -> dict:
    machine = platform.machine()
    system = platform.system()
    suitable = system == "Linux" and machine == "x86_64"
    return {
        "host": {"os": f"{system} {platform.release()}", "machine": machine, "cpu": platform.processor() or machine},
        "compiler": _compiler(),
        "timer": timer_info(),
        "host_suitable_for_cve_timing": suitable,
        "reason": (
            "host meets the Linux x86_64 requirement"
            if suitable
            else f"{system}/{machine}: not Linux x86_64; timer resolution ~{timer_info()['resolution_ns']:.2f} ns, "
            "no core pinning/turbo control — real-CVE timing measurement is not done here (see track-f.md)"
        ),
    }


def write_environment(path) -> None:
    import json
    from pathlib import Path

    Path(path).write_text(json.dumps(describe_timing_host(), indent=2) + "\n")
