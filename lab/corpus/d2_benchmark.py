"""D2 — ECDLP benchmark corpus (Revised spec §12 D2).

The committed CSV is the real baseline-A sweep (exhaustive/BSGS vs Pollard rho on toy curves).
We map it to the required minimum fields: curve_id, algorithm, n_bits, trial, operations,
cpu_cycles, wall_time, memory, recovered. `cpu_cycles` and `memory` are **null** because this
host did not measure them (no RDTSC/perf and no RSS instrumentation in the original run); the
limitation is explicit instead of being filled with an invented number.
"""

import argparse
import csv
import hashlib
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CSV_PATH = ROOT / "docs" / "experiments" / "data" / "baseline-a-20261202T032300Z.csv"
D1_PATH = ROOT / "data" / "public-corpus" / "D1" / "curves.json"
OUT_PATH = ROOT / "data" / "public-corpus" / "D2" / "ecdlp-benchmarks.json"


def _load_curves() -> dict[str, str]:
    d1 = json.loads(D1_PATH.read_text())
    return {c["name"]: c["n"] for c in d1["curves"] if c["name"].startswith("toy")}


def build_d2(csv_path: Path = CSV_PATH, d1_path: Path = D1_PATH) -> dict:
    curves = {c["name"]: c["n"] for c in json.loads(d1_path.read_text())["curves"]}
    rows = []
    with csv_path.open(newline="") as f:
        for r in csv.DictReader(f):
            bits = int(r["bits"])
            curve_id = f"toy{bits}"
            n = int(curves[curve_id])
            ops = int(r["group_ops"])
            rows.append({
                "curve_id": curve_id,
                "algorithm": r["solver"],
                "n_bits": bits,
                "subgroup_n": str(n),
                "trial": int(r["trial"]),
                "operations": ops,
                "cpu_cycles": None,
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
            "memory_bytes": None,
            "note": "cpu_cycles/memory were not instrumented in the committed baseline run; null means not measured, not zero.",
        },
        "trials": rows,
        "summary": summary,
    }


def write_d2(csv_path: Path = CSV_PATH, out: Path = OUT_PATH) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_d2(csv_path), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT_PATH)
    args = ap.parse_args()
    print(write_d2(out=args.out))
