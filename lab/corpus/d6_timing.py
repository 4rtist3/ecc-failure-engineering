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

Layout (review item L12): the two targets are measured in ONE process, interleaved pair by pair.
Every trial measures the vuln and the ct build back to back and the target that goes first
alternates per trial, so background noise / thermal drift hits both sides of a pair equally instead
of biasing one side. Each trial therefore contributes 4 traces (target × bit class) and every
(target, bit) class has `traces_per_class` traces.

`timestamp_ns` is read from the monotonic clock by the collector immediately before the measurement
it labels — it is part of the measurement record, not assigned when the file is written.

Field names (Revised spec §12 D6 minimum fields: operation, curve, build, mitigation, trial,
cpu_cycles, timestamp, leakage_label): every spec name is kept; the spec's `timestamp` is stored as
`timestamp_ns` with a unit suffix, the same convention as D2's `wall_time_s` / `memory_bytes`.
`wall_time_ns` and `target` are extra columns. `cpu_cycles` counts the counter named in
`cycles_counter` (`cpu_cycles_unit`) — D2's `cpu_cycles` is real core cycles, so the two columns are
not comparable; `cpu_cycles_vs_d2` in the metadata says so next to the data.
"""

import argparse
import json
import platform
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

#: unit of the `cpu_cycles` column, by hardware counter (the human sentence is `cycles_note`)
_CYCLES_UNIT = {"rdtsc": "rdtsc_ticks", "cntvct_el0": "cntvct_el0_ticks", "none": "none"}

#: one (target, bit) record of a trial, in the order the probe emits it
PAIR_BITS = (0, 1)


def pair_order(trial: int) -> tuple[str, ...]:
    """Target order of one trial: alternates so neither target is always measured first."""
    return ("ct", "vuln") if trial % 2 else ("vuln", "ct")


def compiler() -> str | None:
    """The project's C compiler (`$CC`, else clang/gcc/cc), or None — same choice as Track F."""
    from lab.track_f.environment import compiler_command

    try:
        return compiler_command()
    except FileNotFoundError:
        return None


def compile_probe(src: Path = PROBE_SRC, out_dir: Path = BUILD_DIR, cc: str | None = None) -> Path:
    cc = cc or compiler()
    if cc is None:
        raise FileNotFoundError("no C compiler for the D6 probe: install gcc/clang or set $CC")
    out_dir.mkdir(parents=True, exist_ok=True)
    binary = out_dir / "d6_probe"
    subprocess.run(cc.split() + ["-O2", "-std=gnu11", "-o", str(binary), str(src)], check=True,
                   capture_output=True, text=True, timeout=120)
    return binary


def _native_rows(trials: int, binary: Path) -> tuple[list[dict], dict]:
    """One probe run: both targets interleaved, 4 measurement records per trial, in measurement order."""
    proc = subprocess.run([str(binary), str(trials), str(_SCALE)], check=True, capture_output=True, text=True,
                          timeout=1800)
    lines = proc.stdout.strip().splitlines()
    footer = json.loads(lines[-1])
    rows = [json.loads(x) for x in lines[:-1]]
    if len(rows) != 4 * trials:
        raise RuntimeError(f"D6 probe returned {len(rows)} measurements, expected {4 * trials}")
    for trial in range(trials):
        block = rows[4 * trial:4 * trial + 4]
        expected = [(t, b) for t in pair_order(trial) for b in PAIR_BITS]
        got = [(r["target"], r["bit"]) for r in block]
        if got != expected or {r["trial"] for r in block} != {trial}:
            raise RuntimeError(f"D6 probe broke the interleave schedule at trial {trial}: {got}")
    return rows, footer


def _python_sample(bit: int, target: str) -> tuple[int, int]:
    """(wall ns, measurement-time monotonic stamp) of one synthetic sample."""
    stamp = time.monotonic_ns()
    t0 = time.perf_counter_ns()
    acc = 0
    for i in range(_PY_WORK if (target == "vuln" and bit) or target == "ct" else 1):
        acc += i & 1
    t1 = time.perf_counter_ns()
    # Vòng lặp trên là khối lượng công việc được đo; `acc` giữ cho thân vòng lặp có việc làm thật. Số hạng
    # `acc & 0` từng được cộng vào kết quả nhưng luôn bằng 0 nên đã bỏ (không đổi phép đo).
    return t1 - t0, stamp


def _medians(rows: list[dict], key: str) -> dict:
    return {
        f"{t}_bit{b}": statistics.median(r[key] for r in rows if r["target"] == t and r["leakage_label"] == b)
        for t in TARGETS for b in (0, 1)
    }


def build_d6(traces_per_class: int = DEFAULT_TRACES_PER_CLASS, collector: str = "auto") -> tuple[list[dict], dict]:
    """The D6 corpus. `collector` = native | python | auto (native when a compiler exists, else python)."""
    if collector not in ("auto", "native", "python"):
        raise ValueError("collector must be auto, native or python")
    if traces_per_class < 1:
        raise ValueError("traces_per_class must be >= 1")
    # Bắt compiler đúng một lần: dùng lại cho compile_probe và cho chuỗi `--version` bên dưới, để không
    # gọi lại một hàm có thể trả None giữa hai lần gọi.
    cc = compiler() if collector in ("auto", "native") else None
    if collector == "auto":
        collector = "native" if cc is not None else "python"
    rows: list[dict] = []
    info: dict = {}
    if collector == "native":
        if cc is None:
            raise FileNotFoundError("no C compiler for the D6 probe: install gcc/clang or set $CC")
        binary = compile_probe(cc=cc)
        raw, footer = _native_rows(traces_per_class, binary)
        build, operation, timer = "c-native-1.0", "scalar_mult_step_stand-in", "clock_gettime(CLOCK_MONOTONIC)"
        cycles_counter = footer["cycles_counter"]
        version = subprocess.run(cc.split() + ["--version"], capture_output=True, text=True,
                                 timeout=60).stdout.splitlines()
        info = {
            "collector": "native-c",
            "probe_source": "lab/corpus/d6_probe.c",
            "compiler": version[0] if version else f"{cc} (--version printed nothing)",
            "cycles_counter": cycles_counter,
            "cycles_note": {
                "rdtsc": "x86 time-stamp counter ticks (core cycles; frequency not locked on this host)",
                "cntvct_el0": "ARM virtual counter ticks at the system counter frequency — not core cycles",
                "none": "no hardware counter on this architecture: cpu_cycles is null",
            }[cycles_counter],
            "checksum": footer["checksum"],
            "work_scale": _SCALE,
        }
        for rec in raw:
            cyc = None if cycles_counter == "none" else rec["cyc"]
            rows.append({
                "operation": operation,
                "curve": "stand-in",
                "build": build,
                "mitigation": "constant-time" if rec["target"] == "ct" else "vulnerable",
                "trial": rec["trial"],
                "cpu_cycles": cyc,
                "timestamp_ns": rec["ts"],
                "wall_time_ns": rec["ns"],
                "leakage_label": rec["bit"],
                "target": rec["target"],
            })
    else:
        build, operation, timer = "python-synthetic-1.0", "scalar_mult_step_stand-in", "time.perf_counter_ns"
        info = {"collector": "python-synthetic", "cycles_counter": "none", "work_scale": _PY_WORK}
        for trial in range(traces_per_class):
            for target in pair_order(trial):
                for bit in PAIR_BITS:
                    ns, stamp = _python_sample(bit, target)
                    rows.append({
                        "operation": operation,
                        "curve": "stand-in",
                        "build": build,
                        "mitigation": "constant-time" if target == "ct" else "vulnerable",
                        "trial": trial,
                        "cpu_cycles": None,
                        "timestamp_ns": stamp,
                        "wall_time_ns": ns,
                        "leakage_label": bit,
                        "target": target,
                    })
    stamps = [r["timestamp_ns"] for r in rows]
    if any(b < a for a, b in zip(stamps, stamps[1:])):
        raise RuntimeError("D6 timestamps are not monotonic in measurement order")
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
        "cpu_cycles_unit": _CYCLES_UNIT[info["cycles_counter"]],
        "cpu_cycles_vs_d2": "D6 `cpu_cycles` counts the counter named in `cycles_counter`; D2 `cpu_cycles` is "
                            "perf_event_open(PERF_COUNT_HW_CPU_CYCLES), i.e. real core cycles. Same column name "
                            "(Revised spec §12), different units — the two are not comparable.",
        **{k: v for k, v in info.items() if k not in ("collector", "cycles_counter")},
        "traces_per_class": traces_per_class,
        "total_traces": len(rows),
        "order": "trials × pairs: each trial measures the vuln and ct targets back to back; the target "
                 "that goes first alternates per trial (even trial: vuln,ct / odd trial: ct,vuln); "
                 "within a target bit0 then bit1 — 4 records per trial, written in measurement order",
        "interleave": {
            "method": "pairwise target interleave inside one probe process (vuln and ct measured back to back)",
            "rounds": traces_per_class,
            "pairs_per_round": 1,
            "records_per_pair": 4,
            "target_order": "alternating per trial (even: vuln,ct / odd: ct,vuln)",
            "bit_order": "bit0 then bit1 within a target",
            "rationale": "background noise / thermal drift hits both targets of a pair equally instead of "
                         "biasing one side (the previous layout measured all vuln traces, then all ct traces)",
        },
        "timestamp_source": "monotonic clock read by the collector immediately before the measurement it "
                            "labels (CLOCK_MONOTONIC ns since boot — NOT a wall-clock epoch, NOT assigned at write time)",
        "spec_field_mapping": "Revised spec §12 D6 minimum fields: operation, curve, build, mitigation, trial, "
                              "cpu_cycles, timestamp, leakage_label. Every spec name is kept; the spec's "
                              "`timestamp` is stored as `timestamp_ns` (unit suffix, the same convention as "
                              "D2's `wall_time_s`/`memory_bytes`); `wall_time_ns` and `target` are extra columns.",
        "measure_span_ns": stamps[-1] - stamps[0],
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
