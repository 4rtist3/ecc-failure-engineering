"""D6 — timing/side-channel corpus (Revised spec §12 D6): 100 000 traces with a real measurement.

Collector
  native   (default when a C compiler is available) `lab/corpus/d6_probe.c`: wall time by
           clock_gettime(CLOCK_MONOTONIC) + a hardware counter (RDTSC on x86, CNTVCT_EL0 on aarch64).
  python   fallback for a host without a compiler: time.perf_counter_ns, `cpu_cycles` null.

The WORKLOAD is synthetic in both modes — a multiply-add chain standing in for a scalar
multiplication whose length depends on one secret bit (vuln) or is fixed (ct). It is not a CVE
measurement and the host is not claimed to be suitable for one. The native Track F probe
(`lab/track_f/probe/probe.c`) is the real measurement path of the fault loop; this corpus is the
reproducible starting set the spec asks for.

Layout: targets vuln/ct × `traces_per_class` trials × 2 bit classes, bit0 and bit1 measured back to
back (interleaved), so every (target, bit) class has `traces_per_class` traces.
"""

import argparse
import json
import platform
import shutil
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_PATH = ROOT / "data" / "public-corpus" / "D6" / "timing-traces.jsonl"
META_PATH = ROOT / "data" / "public-corpus" / "D6" / "timing-metadata.json"
PROBE_SRC = Path(__file__).resolve().parent / "d6_probe.c"
BUILD_DIR = ROOT / "runtime" / "d6"

#: 25 000 × 2 targets × 2 bit classes = 100 000 traces (the Revised spec's starting size).
DEFAULT_TRACES_PER_CLASS = 25_000
TARGETS = ("vuln", "ct")
_SCALE = 20_000  # ≈ 35 µs a trace on the reference host: ~800 clock quanta of a 25 MHz counter
_PY_WORK = 2500


def compiler() -> str | None:
    """The project's C compiler (`$CC`, else clang/gcc/cc), or None — same choice as Track F."""
    from lab.track_f.environment import compiler_command

    try:
        return compiler_command()
    except FileNotFoundError:
        return None


def compile_probe(src: Path = PROBE_SRC, out_dir: Path = BUILD_DIR) -> Path:
    cc = compiler()
    if cc is None:
        raise FileNotFoundError("no C compiler for the D6 probe: install gcc/clang or set $CC")
    out_dir.mkdir(parents=True, exist_ok=True)
    binary = out_dir / "d6_probe"
    subprocess.run(cc.split() + ["-O2", "-std=gnu11", "-o", str(binary), str(src)], check=True,
                   capture_output=True, text=True, timeout=120)
    return binary


def _native_rows(target: str, trials: int, binary: Path) -> tuple[list[tuple[int, int]], dict]:
    """[(ns, cycles)] for bit0 of every trial then bit1 — one probe run; interleaving is restored by the caller."""
    proc = subprocess.run([str(binary), target, str(trials), str(_SCALE)], check=True, capture_output=True, text=True, timeout=600)
    lines = proc.stdout.strip().splitlines()
    footer = json.loads(lines[-1])
    rows = [json.loads(x) for x in lines[:-1]]
    if len(rows) != trials:
        raise RuntimeError(f"D6 probe returned {len(rows)} trials, expected {trials}")
    return rows, footer


def _python_ns(bit: int, target: str) -> int:
    t0 = time.perf_counter_ns()
    acc = 0
    for i in range(_PY_WORK if (target == "vuln" and bit) or target == "ct" else 1):
        acc += i & 1
    t1 = time.perf_counter_ns()
    return t1 - t0 + (acc & 0)


def _medians(rows: list[dict], key: str) -> dict:
    return {
        f"{t}_bit{b}": statistics.median(r[key] for r in rows if r["target"] == t and r["leakage_label"] == b)
        for t in TARGETS for b in (0, 1)
    }


def build_d6(traces_per_class: int = DEFAULT_TRACES_PER_CLASS, collector: str = "auto") -> tuple[list[dict], dict]:
    """The D6 corpus. `collector` = native | python | auto (native when a compiler exists, else python)."""
    if collector not in ("auto", "native", "python"):
        raise ValueError("collector must be auto, native or python")
    if collector == "auto":
        collector = "native" if compiler() is not None else "python"
    rows: list[dict] = []
    info: dict = {}
    if collector == "native":
        binary = compile_probe()
        raw: dict[str, list[dict]] = {}
        footers: dict[str, dict] = {}
        for target in TARGETS:
            raw[target], footers[target] = _native_rows(target, traces_per_class, binary)
        build, operation, timer = "c-native-1.0", "scalar_mult_step_stand-in", "clock_gettime(CLOCK_MONOTONIC)"
        cycles_counter = footers[TARGETS[0]]["cycles_counter"]
        if len({f["cycles_counter"] for f in footers.values()}) != 1:
            raise RuntimeError("D6 probe reported different counters for the two targets")
        info = {
            "collector": "native-c",
            "probe_source": "lab/corpus/d6_probe.c",
            "compiler": subprocess.run(compiler().split() + ["--version"], capture_output=True, text=True).stdout.splitlines()[0],
            "cycles_counter": cycles_counter,
            "cycles_note": {
                "rdtsc": "x86 time-stamp counter ticks (core cycles; frequency not locked on this host)",
                "cntvct_el0": "ARM virtual counter ticks at the system counter frequency — not core cycles",
                "none": "no hardware counter on this architecture: cpu_cycles is null",
            }[cycles_counter],
            "checksum": {t: footers[t]["checksum"] for t in TARGETS},
            "work_scale": _SCALE,
        }
    else:
        build, operation, timer = "python-synthetic-1.0", "scalar_mult_step_stand-in", "time.perf_counter_ns"
        info = {"collector": "python-synthetic", "cycles_counter": "none", "work_scale": _PY_WORK}

    for target in TARGETS:
        for trial in range(traces_per_class):
            for bit in (0, 1):  # interleaved class order: bit0 and bit1 of one trial are adjacent
                if collector == "native":
                    rec = raw[target][trial]
                    ns, cyc = rec["ns"][bit], rec["cyc"][bit]
                    cyc = None if info["cycles_counter"] == "none" else cyc
                else:
                    ns, cyc = _python_ns(bit, target), None
                rows.append({
                    "operation": operation,
                    "curve": "stand-in",
                    "build": build,
                    "mitigation": "constant-time" if target == "ct" else "vulnerable",
                    "trial": trial,
                    "cpu_cycles": cyc,
                    "timestamp_ns": time.time_ns(),
                    "wall_time_ns": ns,
                    "leakage_label": bit,
                    "target": target,
                })
    meta = {
        "schema_version": 2,
        "description": "D6: timing trace corpus. Real measurement (native C probe when available); synthetic workload standing in for a scalar multiplication — not a CVE measurement.",
        "source_type": "synthetic",
        "label": "synthetic",
        "host_suitable_for_cve_timing": False,
        "host": platform.platform(),
        "python": platform.python_version(),
        "collector": info["collector"],
        "timer": timer,
        "cycles_counter": info["cycles_counter"],
        **{k: v for k, v in info.items() if k not in ("collector", "cycles_counter")},
        "traces_per_class": traces_per_class,
        "total_traces": len(rows),
        "order": "targets vuln,ct × trials × bits 0,1 (bit classes of a trial measured back to back)",
        "median_ns": _medians(rows, "wall_time_ns"),
        "note": "Synthetic calibration signal only. The native C probe is the real path when clang/gcc is available.",
    }
    if collector == "native" and info["cycles_counter"] != "none":
        meta["median_cpu_cycles"] = _medians(rows, "cpu_cycles")
    return rows, meta


def write_d6(out: Path = OUT_PATH, meta_path: Path = META_PATH, traces_per_class: int = DEFAULT_TRACES_PER_CLASS,
             collector: str = "auto") -> tuple[Path, Path]:
    out.parent.mkdir(parents=True, exist_ok=True)
    rows, meta = build_d6(traces_per_class, collector)
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    return out, meta_path


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    ap.add_argument("--meta", type=Path, default=META_PATH)
    ap.add_argument("--traces-per-class", type=int, default=DEFAULT_TRACES_PER_CLASS,
                    help=f"traces per (target, bit) class; default {DEFAULT_TRACES_PER_CLASS} → 100 000 traces")
    ap.add_argument("--collector", choices=("auto", "native", "python"), default="auto")
    args = ap.parse_args()
    print(write_d6(args.out, args.meta, args.traces_per_class, args.collector))
