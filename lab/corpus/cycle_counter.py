"""CPU counter available in this container, with an honest label for what it is.

Probe order (first usable wins):
  1. perf_event_open(PERF_COUNT_HW_CPU_CYCLES) -- a real CPU-cycle counter. In a container it is normally
     denied (kernel.perf_event_paranoid >= 2 without CAP_PERFMON, seccomp), so `perf_cycles_probe()` only
     PROBES it and records the errno as the reason when it is refused; `open_cycle_counter()` actually opens
     it for a measurement when the process holds CAP_PERFMON (or CAP_SYS_ADMIN).
  2. aarch64 `cntvct_el0` -- the ARM generic timer. It counts at a fixed frequency (`cntfrq_el0`, typically
     25-1000 MHz), independent of the core clock: it is a hardware TICK counter, NOT a CPU-cycle counter.
     It is reported as `timer_ticks`, never as `cpu_cycles`.
  3. nothing -> null with a reason.
"""

import ctypes
import errno
import os
import platform
import subprocess
import tempfile
from pathlib import Path

_C_SRC = r"""
#include <stdint.h>
uint64_t ecclab_cntvct(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }
uint64_t ecclab_cntfrq(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
"""
_PERF_NR = {"aarch64": 241, "x86_64": 298}

#: label written into the corpus for a measured cycle column (never a tick counter)
CYCLE_COUNTER_TYPE = "perf_event_open(PERF_COUNT_HW_CPU_CYCLES)"
CYCLE_COUNTER_SCOPE = "calling thread of the isolated child, exclude_kernel|exclude_hv"
CYCLE_COUNTER_REQUIRES = "CAP_PERFMON or CAP_SYS_ADMIN when kernel.perf_event_paranoid >= 2"


def perf_event_paranoid() -> int | None:
    """`kernel.perf_event_paranoid` when the file is readable, else None."""
    try:
        return int(Path("/proc/sys/kernel/perf_event_paranoid").read_text().strip())
    except (OSError, ValueError):
        return None


def _open_perf_cycles_fd() -> tuple[int, str]:
    """(fd, "") on success, (-1, reason) when perf_event_open(PERF_COUNT_HW_CPU_CYCLES) is refused."""
    nr = _PERF_NR.get(platform.machine())
    if nr is None:
        return -1, f"perf_event_open syscall number unknown for {platform.machine()}"
    libc = ctypes.CDLL(None, use_errno=True)
    attr = bytearray(128)
    attr[4:8] = (128).to_bytes(4, "little")  # size; type=0 (HARDWARE), config=0 (CPU_CYCLES)
    attr[40:48] = ((1 << 5) | (1 << 6)).to_bytes(8, "little")  # exclude_kernel | exclude_hv
    buf = (ctypes.c_char * 128).from_buffer(attr)
    fd = libc.syscall(nr, buf, 0, -1, -1, 0)
    if fd < 0:
        e = ctypes.get_errno()
        paranoid = perf_event_paranoid()
        return -1, (f"perf_event_open(CPU_CYCLES) refused: errno {e} "
                    f"({errno.errorcode.get(e, '?')}: {os.strerror(e)}); "
                    f"kernel.perf_event_paranoid={paranoid if paranoid is not None else 'unreadable'}")
    return fd, ""


def perf_cycles_probe() -> tuple[bool, str]:
    """(usable, detail). Opens a CPU_CYCLES counter on this process and closes it again."""
    fd, reason = _open_perf_cycles_fd()
    if fd < 0:
        return False, reason
    os.close(fd)
    return True, "perf_event_open(CPU_CYCLES) opened"


def open_cycle_counter():
    """Open a real CPU-cycle counter for THIS process: (read_fn, info) or (None, reason).

    `read_fn()` returns the raw cycle count of the calling thread (kernel and hypervisor time excluded).
    With `kernel.perf_event_paranoid >= 2` the syscall needs CAP_PERFMON or CAP_SYS_ADMIN, so the D2
    measurement container runs with `--cap-add PERFMON`; without it the reason is returned and the caller
    records `cpu_cycles: null` instead of estimating anything.
    """
    fd, reason = _open_perf_cycles_fd()
    if fd < 0:
        return None, reason

    def read() -> int:
        return int.from_bytes(os.read(fd, 8), "little")

    return read, {"type": CYCLE_COUNTER_TYPE, "scope": CYCLE_COUNTER_SCOPE,
                  "requires": CYCLE_COUNTER_REQUIRES, "syscall_nr": _PERF_NR[platform.machine()]}


def load_tick_counter(library: str):
    """Load an already compiled cntvct helper (the D2 measurement child uses this)."""
    lib = ctypes.CDLL(library)
    lib.ecclab_cntvct.restype = lib.ecclab_cntfrq.restype = ctypes.c_uint64
    return lib.ecclab_cntvct, {"type": "arm_cntvct_el0", "hz": int(lib.ecclab_cntfrq()), "library": library}


def open_tick_counter(workdir: Path | None = None):
    """Compile the cntvct helper; return (read_fn, info) or (None, reason)."""
    if platform.machine() != "aarch64":
        return None, f"no ARM generic timer on {platform.machine()} (cntvct_el0 helper is aarch64-only)"
    from lab.track_f.environment import compiler_command

    d = Path(workdir or tempfile.mkdtemp(prefix="ecclab-cnt-"))
    src, so = d / "cnt.c", d / "libcnt.so"
    src.write_text(_C_SRC)
    try:
        subprocess.run(compiler_command().split() + ["-O2", "-shared", "-fPIC", "-o", str(so), str(src)],
                       check=True, capture_output=True)
        lib = ctypes.CDLL(str(so))
        lib.ecclab_cntvct.restype = lib.ecclab_cntfrq.restype = ctypes.c_uint64
        hz = int(lib.ecclab_cntfrq())
        lib.ecclab_cntvct()  # fail here (SIGILL would kill us) only if EL0 access were disabled; Track F relies on the same
    except Exception as e:  # no compiler etc.
        return None, f"cntvct_el0 helper could not be built/run: {type(e).__name__}"
    return lib.ecclab_cntvct, {"type": "arm_cntvct_el0", "hz": hz, "library": str(so)}
