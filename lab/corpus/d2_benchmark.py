"""D2 — ECDLP benchmark corpus (Revised spec §12 D2).

The committed CSV is the real baseline-A sweep (exhaustive/BSGS vs Pollard rho on toy curves).
We map it to the required minimum fields: curve_id, algorithm, n_bits, trial, operations,
cpu_cycles, wall_time, memory, recovered. `cpu_cycles` and `memory` are **null** because this
host did not measure them (no RDTSC/perf and no RSS instrumentation in the original run); the
limitation is explicit instead of being filled with an invented number.

Task 15 adds an IN-CONTAINER re-measurement of every (curve, algorithm, trial) cell on a deterministic
key, using the counter the container actually offers (`lab.corpus.cycle_counter`). On this aarch64 container
`perf_event_open(CPU_CYCLES)` is refused, so `cpu_cycles` stays null WITH a reason, and the real hardware
reading is reported separately as `timer_ticks` (ARM `cntvct_el0`, a fixed-frequency timer, NOT CPU cycles).
Tick counts vary run to run; they are measurements, not reproducible vectors.
"""

import argparse
import csv
import hashlib
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

from lab.corpus.cycle_counter import open_tick_counter, perf_cycles_probe

ROOT = Path(__file__).resolve().parents[2]
CSV_PATH = ROOT / "docs" / "experiments" / "data" / "baseline-a-20261202T032300Z.csv"
D1_PATH = ROOT / "data" / "public-corpus" / "D1" / "curves.json"
OUT_PATH = ROOT / "data" / "public-corpus" / "D2" / "ecdlp-benchmarks.json"


def _load_curves() -> dict[str, str]:
    d1 = json.loads(D1_PATH.read_text())
    return {c["name"]: c["n"] for c in d1["curves"] if c["name"].startswith("toy")}


def _container_measure(curve_id: str, algorithm: str, trial: int, read) -> dict:
    """Re-run one cell in this container on a deterministic key; ticks bracket only the solver call."""
    from lab.baselines.ecdlp.bsgs import bsgs
    from lab.baselines.ecdlp.rho import pollard_rho
    from lab.common.curves import load_d1
    from lab.common.ec import mul

    c = load_d1()[curve_id]
    d = int.from_bytes(hashlib.sha256(f"D2|{curve_id}|{algorithm}|{trial}".encode()).digest(), "big") % (c.n - 1) + 1
    Q = mul(c, d, c.G)
    t0 = read()
    if algorithm == "bsgs":
        got, ops = bsgs(c, c.G, Q, c.n)
    else:
        got, ops = pollard_rho(c, c.G, Q, c.n, seed=trial, max_steps=50 * math.isqrt(c.n))
    t1 = read()
    return {"timer_ticks": int(t1 - t0), "operations": ops, "recovered": got == d}


def build_d2(csv_path: Path = CSV_PATH, d1_path: Path = D1_PATH, measure: bool = False) -> dict:
    perf_ok, perf_detail = perf_cycles_probe()
    read, tick_info = open_tick_counter() if measure else (None, "not measured in this build (build_d2(measure=False))")
    if perf_ok:  # a real cycle counter exists but this module does not drive it: never pretend otherwise
        null_reason = "perf_event_open(CPU_CYCLES) is available but not wired into D2; cpu_cycles not recorded"
    else:
        null_reason = perf_detail + "; no CPU-cycle counter in this container"
    curves = {c["name"]: c["n"] for c in json.loads(d1_path.read_text())["curves"]}
    rows = []
    with csv_path.open(newline="") as f:
        for r in csv.DictReader(f):
            bits = int(r["bits"])
            curve_id = f"toy{bits}"
            n = int(curves[curve_id])
            ops = int(r["group_ops"])
            row_extra = {}
            if read is not None:
                m = _container_measure(curve_id, r["solver"], int(r["trial"]), read)
                row_extra = {"timer_ticks": m["timer_ticks"], "timer_counter": tick_info["type"],
                             "container_operations": m["operations"], "container_recovered": m["recovered"]}
            rows.append({
                "curve_id": curve_id,
                "algorithm": r["solver"],
                "n_bits": bits,
                "subgroup_n": str(n),
                "trial": int(r["trial"]),
                "operations": ops,
                "cpu_cycles": None,
                "cpu_cycles_null_reason": null_reason,
                **row_extra,
                "wall_time_s": float(r["seconds"]),
                "memory_bytes": None,
                "recovered": r["outcome"] == "recovered",
                "run_id": r["run_id"],
                "status": r["status"],
                "sqrt_n": str(math.isqrt(n)),
                "operations_per_sqrt_n": round(ops / math.isqrt(n), 4),
            })
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        groups[(r["curve_id"], r["algorithm"])].append(r)
    summary = []
    for (curve_id, algorithm), rs in sorted(groups.items()):
        ops = [x["operations"] for x in rs]
        summary.append({
            "curve_id": curve_id,
            "algorithm": algorithm,
            "n_bits": rs[0]["n_bits"],
            "trials": len(rs),
            "successes": sum(1 for x in rs if x["recovered"]),
            "success_rate": round(sum(1 for x in rs if x["recovered"]) / len(rs), 4),
            "median_operations": statistics.median(ops),
            "median_wall_time_s": round(statistics.median(x["wall_time_s"] for x in rs), 6),
            "median_operations_per_sqrt_n": round(statistics.median(x["operations_per_sqrt_n"] for x in rs), 4),
            "median_timer_ticks": statistics.median(x["timer_ticks"] for x in rs) if read is not None else None,
        })
    return {
        "schema_version": 1,
        "description": "D2: ECDLP benchmark corpus (baseline A: exhaustive/BSGS vs Pollard rho on toy curves).",
        "source_type": "synthetic",
        "source": str(csv_path.relative_to(ROOT)),
        "source_sha256": hashlib.sha256(csv_path.read_bytes()).hexdigest(),
        "measurement": {
            "timer": "python monotonic wall clock (seconds)",
            "cpu_cycles": None,
            "cpu_cycles_null_reason": null_reason,
            "timer_ticks_counter": ({**tick_info, "is_cpu_cycles": False,
                                     "note": "fixed-frequency generic timer; divide by hz for seconds; NOT a CPU-cycle count"}
                                    if read is not None else None),
            "timer_ticks_unavailable_reason": None if read is not None else tick_info,
            "container_rerun": "timer_ticks/container_* come from re-running each cell on a deterministic key "
                               "(sha256('D2|curve|algorithm|trial')) in the container; wall_time_s/operations are the original baseline-A run (Apple M1).",
            "memory_bytes": None,
            "note": "cpu_cycles/memory were not instrumented in the committed baseline run; null means not measured, not zero.",
        },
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
    args = ap.parse_args()
    print(write_d2(out=args.out))
