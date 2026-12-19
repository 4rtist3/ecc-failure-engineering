"""Track F F01: standardize the timing host and calibrate the timer.

Timer is platform-aware so the same probe runs on the host the assignment asks for and on the
machine the lab was developed on:
  * Linux x86_64 (required host): clock_gettime(CLOCK_MONOTONIC), already ns. `resolution_ns` is
    MEASURED (median of the smallest observable increments) because clock_getres reports 1 ns,
    which is not the granularity a short operation can be timed at.
  * macOS (Apple Silicon): mach_absolute_time, ticks converted to ns by the timebase
    (125/3 ≈ 41.67 ns on M1). This host is NOT suitable for faithful CVE timing measurement; we
    record that explicitly and run the methodology on synthetic controls instead.
  * Linux aarch64 (the host every committed Track F artifact was measured on): the same
    clock_gettime(CLOCK_MONOTONIC) as x86_64, but the measured resolution is ~40 ns (25 MHz tick),
    so `host_suitable_for_cve_timing` is false here too — see `describe_timing_host`, which is the
    single place that decides suitability from (system, machine, measured resolution).
"""

import ctypes
import json
import os
import platform
import shutil
import subprocess
from statistics import median

CLOCK_MONOTONIC = 1


class _MachTimebase(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


class _Timespec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


def _on_apple() -> bool:
    return platform.system() == "Darwin"


_LIBC = None


def _libc():
    """One handle, created once: re-creating it per call would measure ctypes, not the clock."""
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
        _LIBC.clock_gettime.argtypes = [ctypes.c_int, ctypes.POINTER(_Timespec)]
        _LIBC.clock_gettime.restype = ctypes.c_int
    return _LIBC


def _monotonic_ns() -> int:
    ts = _Timespec()
    libc = _libc()
    if libc.clock_gettime(CLOCK_MONOTONIC, ctypes.byref(ts)) != 0:
        raise OSError(ctypes.get_errno(), "clock_gettime(CLOCK_MONOTONIC) failed")
    return ts.tv_sec * 1_000_000_000 + ts.tv_nsec


def _measured_resolution_ns(max_calls: int = 400_000, want: int = 64) -> float:
    """Median of the smallest positive increments the clock actually shows."""
    incs = []
    prev = _monotonic_ns()
    for _ in range(max_calls):
        cur = _monotonic_ns()
        d = cur - prev
        if d > 0:
            incs.append(d)
            prev = cur
            if len(incs) >= want:
                break
    return float(median(incs)) if incs else 1.0


def _python_timer_info() -> dict:
    """Clock as seen from Python. On Linux this is only an ESTIMATE (upper bound: the interpreter
    overhead is part of every reading); the calibrated value comes from the compiled probe."""
    if _on_apple():
        tb = _MachTimebase()
        libc = ctypes.CDLL(None)
        libc.mach_timebase_info(ctypes.byref(tb))
        return {
            "timer": "mach_absolute_time",
            "timebase_numer": tb.numer,
            "timebase_denom": tb.denom,
            "resolution_ns": tb.numer / tb.denom,
            "resolution_method": "timebase",
        }
    return {
        "timer": "clock_gettime(CLOCK_MONOTONIC)",
        "resolution_ns": round(_measured_resolution_ns(), 2),
        "resolution_method": "python estimate: upper bound (includes interpreter overhead)",
    }


_CALIBRATED: dict | None = None


def calibrated_timer(binary) -> dict | None:
    """Ask the compiled probe for its own clock calibration (`probe timer`). None if it cannot."""
    try:
        out = subprocess.run([str(binary), "timer"], capture_output=True, text=True, timeout=60, check=True)
        info = json.loads(out.stdout.strip().splitlines()[-1])
        res = float(info["resolution_ns"])
        if not (res > 0) or not info.get("timer"):
            return None
    except Exception:
        return None
    info["resolution_ns"] = res
    info["calibrated_by"] = str(binary)
    return info


def set_calibrated_timer(info: dict) -> None:
    global _CALIBRATED
    _CALIBRATED = dict(info)


def timer_info() -> dict:
    """Timer used to interpret traces. After `collector.collect()` ran the native probe this is
    the probe's own calibration (same clock the traces were taken with); before that, and on hosts
    without a C compiler, it is the Python estimate."""
    return dict(_CALIBRATED) if _CALIBRATED else _python_timer_info()


def compiler_command() -> str:
    """C compiler used for the probe. `$CC` wins, else the first of clang / gcc / cc on PATH.

    The SAME command is used for the vulnerable and the fixed build of a cycle, so the two runs
    differ only by the profile parameters, never by the toolchain.
    """
    cc = (os.environ.get("CC") or "").strip()
    if cc:
        return cc
    for cand in ("clang", "gcc", "cc"):
        if shutil.which(cand):
            return cand
    raise FileNotFoundError(
        "no C compiler found: install gcc/clang or set $CC (Track F needs a native build)"
    )


def _compiler() -> str:
    try:
        cmd = compiler_command()
    except FileNotFoundError:
        return "none (no C compiler on this host)"
    try:
        return f"{cmd}: " + subprocess.run(cmd.split() + ["--version"], capture_output=True, text=True, timeout=10).stdout.splitlines()[0]
    except Exception:
        return f"{cmd}: unknown version"


#: A ~300 ns CVE timing signal needs a timer whose measured resolution is well below it; 5 ns is the
#: conservative ceiling (a Python estimate is an upper bound, so this never overstates suitability).
MAX_CVE_TIMER_RESOLUTION_NS = 5.0


def describe_timing_host() -> dict:
    machine = platform.machine()
    system = platform.system()
    timer = timer_info()
    linux_x86 = system == "Linux" and machine == "x86_64"
    fine_timer = float(timer.get("resolution_ns", 0.0)) <= MAX_CVE_TIMER_RESOLUTION_NS
    suitable = linux_x86 and fine_timer
    if suitable:
        reason = (
            f"Linux x86_64 with timer resolution ~{timer['resolution_ns']:.2f} ns <= "
            f"{MAX_CVE_TIMER_RESOLUTION_NS:.0f} ns (still no verified core pinning/turbo control here)"
        )
    elif not linux_x86:
        reason = (
            f"{system}/{machine}: not Linux x86_64; timer resolution ~{timer['resolution_ns']:.2f} ns, "
            "no core pinning/turbo control — real-CVE timing measurement is not done here (see track-f.md)"
        )
    else:
        reason = (
            f"Linux x86_64 but timer resolution ~{timer['resolution_ns']:.2f} ns > "
            f"{MAX_CVE_TIMER_RESOLUTION_NS:.0f} ns, and no verified core pinning/turbo control — "
            "real-CVE timing measurement is not done here (see track-f.md)"
        )
    return {
        "host": {"os": f"{system} {platform.release()}", "machine": machine, "cpu": platform.processor() or machine},
        "compiler": _compiler(),
        "timer": timer,
        "host_suitable_for_cve_timing": suitable,
        "reason": reason,
    }
