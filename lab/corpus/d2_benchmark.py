"""D2 — ECDLP benchmark corpus (Revised spec §12 D2).

The committed CSV is the real baseline-A sweep (exhaustive/BSGS vs Pollard rho on toy curves).
We map it to the required minimum fields: curve_id, algorithm, n_bits, trial, operations,
cpu_cycles, wall_time, memory, recovered.

What is measured where
  historical   `operations` / `wall_time_s` / `recovered` come from the committed baseline-A CSV
               (Apple M1) and are NOT re-measured here.
  container    every (curve, algorithm, trial) cell is re-run in this container on a deterministic
               key (`sha256("D2|curve|algorithm|trial")`) inside a FRESH interpreter, so the numbers
               below belong to that cell alone:
                 timer_ticks           ARM `cntvct_el0` ticks around the solver call (a fixed-frequency
                                       generic timer, NOT a CPU-cycle count)
                 cpu_cycles            `perf_event_open(PERF_COUNT_HW_CPU_CYCLES)` around the solver call
                                       (calling thread, kernel/hypervisor time excluded) when the child
                                       holds CAP_PERFMON
                 cpu_seconds           user+sys CPU time of the solver call (`resource.getrusage`)
                 memory_bytes          peak RSS of the isolated solver process (`ru_maxrss`)
                 memory_baseline_bytes peak RSS of the same process right before the solver call
               `cpu_cycles` stays **null** with the concrete reason whenever `perf_event_open(CPU_CYCLES)`
               is refused (the default container: EPERM, `kernel.perf_event_paranoid=4`); it is never
               estimated. The measurement container therefore runs with `--cap-add PERFMON`.

Tick counts and CPU times vary run to run; they are measurements, not reproducible vectors.
"""

import argparse
import csv
import json
import math
import os
import platform
import statistics
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from lab.common.hashing import sha256_file, sha256_int
from lab.corpus.cycle_counter import (
    CYCLE_COUNTER_REQUIRES,
    CYCLE_COUNTER_SCOPE,
    CYCLE_COUNTER_TYPE,
    load_tick_counter,
    open_cycle_counter,
    open_tick_counter,
    perf_cycles_probe,
)

ROOT = Path(__file__).resolve().parents[2]
CSV_PATH = ROOT / "docs" / "experiments" / "data" / "baseline-a-20261202T032300Z.csv"
D1_PATH = ROOT / "data" / "public-corpus" / "D1" / "curves.json"
OUT_PATH = ROOT / "data" / "public-corpus" / "D2" / "ecdlp-benchmarks.json"
BUILD_DIR = ROOT / "runtime" / "d2"

#: environment variable used to hand the compiled cntvct helper to the isolated measurement child
TICK_LIBRARY_ENV = "ECCLAB_D2_TICK_LIBRARY"
#: environment variable that tells the isolated child to open a real CPU-cycle counter
CYCLES_ENV = "ECCLAB_D2_CYCLES"

#: How the spec's flat minimum-field row is stored (same convention as D6's `spec_field_mapping`).
SPEC_FIELD_MAPPING = (
    "Revised spec §12 D2 minimum fields: curve_id, algorithm, n_bits, trial, operations, cpu_cycles, "
    "wall_time, memory, recovered. Every spec name is kept on every row of `trials[]`; the spec's "
    "`wall_time` is stored as `wall_time_s` and `memory` as `memory_bytes` (unit suffix, the same "
    "convention as D6's `timestamp_ns`). `cpu_cycles` is a per-row measurement — the corpus-level "
    "`measurement.cpu_cycles` stays null because no single aggregate is defined for the corpus."
)


def _cell_key(n: int, curve_id: str, algorithm: str, trial: int) -> int:
    """Deterministic private key of one cell: sha256('D2|curve|algorithm|trial') mod (n-1) + 1."""
    return sha256_int(f"D2|{curve_id}|{algorithm}|{trial}".encode()) % (n - 1) + 1


def _measure_cell_child(curve_id: str, algorithm: str, trial: int) -> dict:
    """Solve one cell in THIS process and report its own CPU time / peak RSS (isolated child)."""
    import resource

    from lab.baselines.ecdlp.bsgs import bsgs
    from lab.baselines.ecdlp.rho import pollard_rho
    from lab.common.curves import load_d1
    from lab.common.ec import mul

    c = load_d1()[curve_id]
    d = _cell_key(c.n, curve_id, algorithm, trial)
    Q = mul(c, d, c.G)
    library = os.environ.get(TICK_LIBRARY_ENV)
    read, tick = load_tick_counter(library) if library else (None, None)
    cycles, cycles_info = (None, f"not requested ({CYCLES_ENV} unset)")
    if os.environ.get(CYCLES_ENV):
        cycles, cycles_info = open_cycle_counter()
    try:
        ru0 = resource.getrusage(resource.RUSAGE_SELF)
        t0 = read() if read else None
        c0 = cycles.read() if cycles else None
        if algorithm == "bsgs":
            got, ops = bsgs(c, c.G, Q, c.n)
        else:
            got, ops = pollard_rho(c, c.G, Q, c.n, seed=trial, max_steps=50 * math.isqrt(c.n))
        t1 = read() if read else None
        c1 = cycles.read() if cycles else None
        ru1 = resource.getrusage(resource.RUSAGE_SELF)
    finally:
        if cycles is not None:
            cycles.close()  # the perf fd belongs to this process: never leak it
    user, system = ru1.ru_utime - ru0.ru_utime, ru1.ru_stime - ru0.ru_stime
    return {
        "timer_ticks": int(t1 - t0) if read else None,
        "timer_counter": tick["type"] if read else None,
        "cpu_cycles": int(c1 - c0) if cycles else None,
        "cpu_cycles_counter": cycles_info["type"] if cycles else None,
        "cpu_cycles_null_reason": None if cycles else cycles_info,
        "operations": ops,
        "recovered": got == d,
        "cpu_seconds": round(user + system, 9),
        "cpu_user_seconds": round(user, 9),
        "cpu_sys_seconds": round(system, 9),
        "memory_bytes": ru1.ru_maxrss * 1024,
        "memory_baseline_bytes": ru0.ru_maxrss * 1024,
    }


def measure_cell(curve_id: str, algorithm: str, trial: int, tick_library: str | None = None,
                 cycles: bool = False) -> dict:
    """Run one cell in a fresh interpreter so that peak RSS / CPU time belong to that cell alone."""
    env = dict(os.environ)
    if tick_library:
        env[TICK_LIBRARY_ENV] = tick_library
    else:
        env.pop(TICK_LIBRARY_ENV, None)
    if cycles:
        env[CYCLES_ENV] = "1"
    else:
        env.pop(CYCLES_ENV, None)
    proc = subprocess.run(
        [sys.executable, "-m", "lab.corpus.d2_benchmark", "--measure-cell", curve_id, algorithm, str(trial)],
        check=True, capture_output=True, text=True, timeout=900, env=env)
    return json.loads(proc.stdout)


def median_measured(rows: list[dict], key: str):
    """Median of `key` over the rows that actually measured it; `None` when no row did.

    A row that was not measured carries no value for the column (`timer_ticks` is null on a host with no tick
    counter, `cpu_cycles` is null without CAP_PERFMON), so the median skips it instead of reading a missing
    column as a number.
    """
    values = [r[key] for r in rows if r.get(key) is not None]
    return statistics.median(values) if values else None


def summarize_groups(rows: list[dict]) -> list[dict]:
    """One summary row per (curve, algorithm) group — pure: no measurement, no file access.

    The historical columns (`operations`, `wall_time_s`, `operations_per_sqrt_n`) exist on every row, so their
    medians cover the whole group; the container columns exist only on rows that were measured, so their medians
    cover those rows alone.
    """
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["curve_id"], r["algorithm"])].append(r)
    summary = []
    for (curve_id, algorithm), rs in sorted(groups.items()):
        measured = [x for x in rs if "cpu_seconds" in x]
        summary.append({
            "curve_id": curve_id,
            "algorithm": algorithm,
            "n_bits": rs[0]["n_bits"],
            "trials": len(rs),
            "successes": sum(1 for x in rs if x["recovered"]),
            "success_rate": round(sum(1 for x in rs if x["recovered"]) / len(rs), 4),
            "median_operations": statistics.median([x["operations"] for x in rs]),
            "median_wall_time_s": round(statistics.median([x["wall_time_s"] for x in rs]), 6),
            "median_operations_per_sqrt_n": round(statistics.median([x["operations_per_sqrt_n"] for x in rs]), 4),
            # Mỗi cột container được lọc theo chính cột đó (median_measured), không theo sự có mặt của
            # `cpu_seconds`: một hàng có timer_ticks mà thiếu cpu_seconds vẫn phải vào median của nó.
            "median_timer_ticks": median_measured(rs, "timer_ticks"),
            "median_cpu_cycles": median_measured(rs, "cpu_cycles"),
            "median_cpu_seconds": round(statistics.median([x["cpu_seconds"] for x in measured]), 9) if measured else None,
            "median_memory_bytes": statistics.median([x["memory_bytes"] for x in measured]) if measured else None,
            "container_success_rate": (round(sum(1 for x in measured if x["container_recovered"]) / len(measured), 4)
                                       if measured else None),
        })
    return summary


def build_d2(csv_path: Path = CSV_PATH, d1_path: Path = D1_PATH, measure: bool = False) -> dict:
    perf_ok, perf_detail = perf_cycles_probe()
    if measure:
        BUILD_DIR.mkdir(parents=True, exist_ok=True)
        # Chỉ cần thông tin counter; hàm đọc tick là của child (child tự nạp thư viện qua TICK_LIBRARY_ENV).
        _, tick_info = open_tick_counter(BUILD_DIR)
    else:
        _, tick_info = None, "not measured in this build (build_d2(measure=False))"
    if not perf_ok:
        null_reason = perf_detail + "; no CPU-cycle counter in this container"
    elif not measure:
        null_reason = "perf_event_open(CPU_CYCLES) not recorded in this build (build_d2(measure=False))"
    else:
        null_reason = None  # decided after the children have reported
    cycles_requested = measure and perf_ok
    tick_library = tick_info.get("library") if isinstance(tick_info, dict) else None
    curves = {c["name"]: c["n"] for c in json.loads(d1_path.read_text())["curves"]}
    rows = []
    with csv_path.open(newline="") as f:
        for r in csv.DictReader(f):
            bits = int(r["bits"])
            curve_id = f"toy{bits}"
            if curve_id not in curves:
                # Hàng sweep mới trong CSV mà D1 chưa có curve: nêu rõ thay vì để KeyError trần.
                raise ValueError(f"baseline-A CSV row (bits={bits}, solver={r['solver']}, trial={r['trial']}) "
                                 f"needs curve '{curve_id}', which is not in {d1_path}")
            n = int(curves[curve_id])
            ops = int(r["group_ops"])
            row_extra = {}
            if measure:
                m = measure_cell(curve_id, r["solver"], int(r["trial"]), tick_library, cycles=cycles_requested)
                row_extra = {
                    "timer_ticks": m["timer_ticks"],
                    "timer_counter": m["timer_counter"],
                    "cpu_cycles": m["cpu_cycles"],
                    "cpu_cycles_counter": m["cpu_cycles_counter"],
                    "cpu_cycles_null_reason": m["cpu_cycles_null_reason"],
                    "container_operations": m["operations"],
                    "container_recovered": m["recovered"],
                    "cpu_seconds": m["cpu_seconds"],
                    "cpu_user_seconds": m["cpu_user_seconds"],
                    "cpu_sys_seconds": m["cpu_sys_seconds"],
                    "memory_bytes": m["memory_bytes"],
                    "memory_baseline_bytes": m["memory_baseline_bytes"],
                }
            rows.append({
                "curve_id": curve_id,
                "algorithm": r["solver"],
                "n_bits": bits,
                "subgroup_n": str(n),
                "trial": int(r["trial"]),
                "operations": ops,
                "cpu_cycles": None,
                "cpu_cycles_counter": None,
                "cpu_cycles_null_reason": null_reason,
                **row_extra,
                "wall_time_s": float(r["seconds"]),
                "recovered": r["outcome"] == "recovered",
                "run_id": r["run_id"],
                "status": r["status"],
                "sqrt_n": str(math.isqrt(n)),
                "operations_per_sqrt_n": round(ops / math.isqrt(n), 4),
            })
    # One corpus-level statement about the cycle column: either every row was measured with the same
    # counter, or every row is null with the same reason. A mixed corpus would be unreadable.
    measured_rows = [r for r in rows if "cpu_seconds" in r]
    child_reasons = [r["cpu_cycles_null_reason"] for r in measured_rows if r["cpu_cycles"] is None]
    cycles_measured = bool(measured_rows) and not child_reasons
    if cycles_measured:
        cycles_counter = {"type": CYCLE_COUNTER_TYPE, "scope": CYCLE_COUNTER_SCOPE, "requires": CYCLE_COUNTER_REQUIRES}
        # The corpus itself has no single cycle number; the measured values live in the rows and in the
        # per-group medians, so the corpus-level field stays null WITH the reason, never as a silent null.
        null_reason = ("no corpus-level aggregate is defined: the measured cycle numbers are per row "
                       "(cpu_cycles) and per group (summary.median_cpu_cycles)")
    else:
        cycles_counter = None
        if perf_ok and child_reasons:
            # Các child có thể hỏng vì lý do khác nhau: nêu mọi lý do phân biệt (theo thứ tự xuất hiện) để
            # câu "mọi hàng null cùng một lý do" ở trên vẫn đúng, thay vì chỉ giữ lý do của child đầu tiên.
            null_reason = "; ".join(dict.fromkeys(child_reasons))
        elif perf_ok and null_reason is None:
            null_reason = "perf_event_open(CPU_CYCLES) could not be opened by the measurement child"
    for r in rows:
        if cycles_measured:
            r["cpu_cycles_counter"] = CYCLE_COUNTER_TYPE
            r["cpu_cycles_null_reason"] = None
        else:
            r["cpu_cycles"] = None
            r["cpu_cycles_counter"] = None
            r["cpu_cycles_null_reason"] = null_reason

    summary = summarize_groups(rows)
    scope_tail = (
        "cpu_cycles is measured per row with perf_event_open(PERF_COUNT_HW_CPU_CYCLES) in an isolated child that "
        "holds CAP_PERFMON; cpu_seconds and memory_bytes are measured for real (see *_source)."
        if cycles_measured else
        "cpu_cycles is null because perf_event_open(CPU_CYCLES) is refused in this container; "
        "cpu_seconds and memory_bytes are measured for real (see *_source)."
    )
    note = (
        "cpu_cycles/cpu_seconds/memory_bytes/timer_ticks are measurements of this run and vary between runs; "
        "operations/wall_time_s are the committed baseline-A values. measurement.cpu_cycles stays null because the "
        "corpus has no single cycle number — see cpu_cycles_null_reason, cpu_cycles_counter and the per-row cpu_cycles."
        if cycles_measured else
        "null means not measured, not zero. cpu_seconds/memory_bytes/timer_ticks are container measurements "
        "of this run and vary between runs; operations/wall_time_s are the committed baseline-A values."
    )
    try:
        source = str(csv_path.relative_to(ROOT))
    except ValueError:  # csv_path nằm ngoài repo: ghi đường dẫn của chính nó thay vì crash
        source = str(csv_path)
    return {
        "schema_version": 1,
        "description": "D2: ECDLP benchmark corpus (baseline A: BSGS vs Pollard rho on toy curves; exhaustive solver available separately in lab/baselines/ecdlp/exhaustive.py).",
        "source_type": "synthetic",
        "source": source,
        "source_sha256": sha256_file(csv_path),
        "measurement": {
            "timer": "python monotonic wall clock (seconds)",
            "cpu_cycles": None,
            "cpu_cycles_null_reason": null_reason,
            "cpu_cycles_counter": cycles_counter,
            "cpu_seconds_source": ("resource.getrusage(RUSAGE_SELF) user+sys delta around the solver call, "
                                   "measured in an isolated child process per cell"
                                   if measure else "not measured in this build (build_d2(measure=False))"),
            "memory_bytes_source": ("resource.getrusage(RUSAGE_SELF).ru_maxrss (peak RSS) of the isolated solver "
                                    "process, after the solver call; memory_baseline_bytes is the same peak right "
                                    "before the call, so the difference is the solver's own footprint"
                                    if measure else "not measured in this build (build_d2(measure=False))"),
            "measurement_isolation": ("one fresh interpreter per (curve, algorithm, trial) cell; ru_maxrss is a "
                                      "process high-water mark and cannot be attributed per cell otherwise"),
            "measurement_host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "python": platform.python_version(),
            } if measure else None,
            "timer_ticks_counter": ({**{k: v for k, v in tick_info.items() if k != "library"}, "is_cpu_cycles": False,
                                     "note": "fixed-frequency generic timer; divide by hz for seconds; NOT a CPU-cycle count"}
                                    if isinstance(tick_info, dict) else None),
            "timer_ticks_unavailable_reason": None if isinstance(tick_info, dict) else tick_info,
            "container_rerun": "timer_ticks/cpu_seconds/memory_bytes/container_* come from re-running each cell on a "
                               "deterministic key (sha256('D2|curve|algorithm|trial')) in the container; "
                               "wall_time_s/operations are the original baseline-A run (Apple M1).",
            "algorithms_in_source": ["bsgs", "rho"],
            "solver_implementations": ["bsgs", "rho", "exhaustive"],
            "source_scope": "The committed baseline-A CSV (Apple M1) covers BSGS and Pollard rho on toy16/toy20/toy24 only. "
                            "The exhaustive (linear-search) solver exists in lab/baselines/ecdlp/exhaustive.py for tiny "
                            "regression tests and is NOT part of these historical rows. Standard curves (P-256, secp256k1) "
                            "are intentionally not benchmarked: generic ECDLP on them is ~2^128 group operations, infeasible "
                            "for this corpus, and there is no honest 'small size' version of a standard curve — a row "
                            "would measure either an impossible computation or a toy curve wearing a standard name. "
                            + scope_tail,
            "note": note,
        },
        "spec_field_mapping": SPEC_FIELD_MAPPING,
        "trials": rows,
        "summary": summary,
    }


def write_d2(csv_path: Path = CSV_PATH, out: Path = OUT_PATH) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_d2(csv_path, measure=True), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    ap.add_argument("--measure-cell", nargs=3, metavar=("CURVE", "ALGORITHM", "TRIAL"),
                    help="internal: solve one cell in this process and print its measurement as JSON")
    args = ap.parse_args()
    if args.measure_cell:
        print(json.dumps(_measure_cell_child(*args.measure_cell)))
    else:
        print(write_d2(out=args.out))
