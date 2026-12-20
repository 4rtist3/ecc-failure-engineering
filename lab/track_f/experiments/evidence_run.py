"""Track F: một lần chạy bằng chứng cho mục 1.b + 1.a.7 của docs/report/independent-review.md.

Ghi vào `runs/track-f/<ts>/` (thư mục `runs/` bị .gitignore — bằng chứng chỉ nằm trên host đo):

* `environment.json`   — host + timer đã hiệu chuẩn bởi chính probe + `host_suitable_for_cve_timing`.
* `probe.json`         — probe C biên dịch thật: backend timer, độ phân giải đo được, lượng tử hoá của trace.
* `collection.json` / `analysis.json` — target tổng hợp `vuln` (cùng tham số với `make run-track TRACK=F`).
* `collection_ct.json` / `analysis_ct.json` — target hằng số-thời-gian `ct` (phía null).
* `fixed_retest.json`  — F07: re-test bản fixed, hai mức kết luận tách rời.
* `holdout.json`       — FP/FN + accuracy trên nửa HELD-OUT, ngưỡng học trên nửa train.
* `p256_control.json`  — âm tính đối chứng trên backend P-256 thật (+ tham chiếu không constant-time).

Raw trace KHÔNG được ghi vào `runs/`: chúng chứa bit lớp (truth). Truth nằm ở `runtime/truth/`.
"""

import argparse
import json
import math
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.common.paths import new_run_dir
from lab.track_f.analysis import analyze
from lab.track_f.collector import compile_probe
from lab.track_f.environment import calibrated_timer, describe_timing_host, set_calibrated_timer
from lab.track_f.experiments.collect_run import collect_dataset
from lab.track_f.experiments.fixed.run_fixed import retest
from lab.common.hashing import sha256_file
from lab.track_f.holdout import heldout_report
from lab.track_f.p256_control import run_control
from lab.track_f.translator import identify_leak


def _sha(path: Path) -> str:
    return sha256_file(path)


def quantization(traces: list[dict], tick_ns: int) -> dict:
    """How quantised are the traces really? A coarse counter shows in the data — but the ns
    conversion is fixed-point, so an occasional reading is NOT an exact multiple of the tick; we
    report the measured fraction instead of assuming 1.0.

    A tick of 0 ns (no calibrated timer, or a clock finer than 0.5 ns) cannot be divided by: the
    report then carries a `reason` and null fractions instead of raising ZeroDivisionError, so a
    reader can tell "not computed" from "computed, none are multiples".
    """
    vals = [int(t["ns"]) for t in traces if not t.get("error")]
    base = {
        "tick_ns": tick_ns, "n_traces_checked": len(vals),
        "min_ns": min(vals) if vals else None, "max_ns": max(vals) if vals else None,
        "gcd_ns": math.gcd(*vals) if vals else None,
    }
    if tick_ns <= 0:
        return {**base, "reason": f"timer tick is {tick_ns} ns (uncalibrated timer, or a clock finer than "
                                  "0.5 ns): the fraction of readings that are multiples of the tick cannot be computed",
                "n_multiples_of_tick": None, "fraction_multiples_of_tick": None, "all_multiples_of_tick": None}
    mult = sum(1 for v in vals if v % tick_ns == 0)
    return {
        **base,
        "n_multiples_of_tick": mult,
        "fraction_multiples_of_tick": mult / len(vals) if vals else None,
        "all_multiples_of_tick": (mult == len(vals)) if vals else None,
    }


def probe_report(traces: list[dict], extra: dict | None = None) -> dict:
    """Compile and run the native probe's own `timer` mode: what clock this host really gives us."""
    exe = compile_probe()
    timer = calibrated_timer(exe)
    if timer:
        set_calibrated_timer(timer)
    host = describe_timing_host()
    tick = int(round(float(timer["resolution_ns"]))) if timer else 0
    rep = {
        "probe_source": "lab/track_f/probe/probe.c",
        "probe_binary": str(exe), "probe_sha256": _sha(exe),
        "compiler": host["compiler"],
        "timer": timer,
        "host": host["host"],
        "host_suitable_for_cve_timing": host["host_suitable_for_cve_timing"],
        "reason": host["reason"],
        "timer_backend_is_rdtsc": False,
        # A calibrated timer always gets a quantization block (with a `reason` when its tick rounds to
        # 0 ns); only a FAILED calibration leaves the block out, and says why.
        "quantization": quantization(traces, tick) if timer else None,
    }
    if timer is None:
        rep["quantization_reason"] = ("the probe's timer self-calibration failed: no calibrated tick to "
                                     "quantise the traces against")
    if extra:
        rep["host_native_probe"] = extra
    return rep


def _holdout_block(traces: list[dict], bits: str) -> dict:
    return {
        "n_traces": len(traces),
        "unlabeled": heldout_report(traces, bits, mode="unlabeled"),
        "labeled_train": heldout_report(traces, bits, mode="labeled_train"),
        "translator_gate": identify_leak(traces, bits),
    }


def run_evidence(runs_root: Path, truth_root: Path, *, n_per_class: int = 200, scale: int = 1000,
                 trials: int = 50, seed: int = 1, p256_n_per_class: int = 100, p256_trials: int = 30,
                 p256_zero_msb_bits: tuple[int, ...] = (1, 128),
                 extra_probe: dict | None = None) -> dict:
    truth_dir = truth_root / "track-f-evidence"
    ds = collect_dataset("vuln", n_per_class=n_per_class, scale=scale, seed=seed,
                         truth_dir=truth_dir, trials=trials)
    bits = (truth_dir / "class_bits").read_text()
    analysis = analyze(ds["traces"])
    ds_ct = collect_dataset("ct", n_per_class=n_per_class, scale=scale, seed=seed,
                            truth_dir=truth_dir, trials=trials)
    analysis_ct = analyze(ds_ct["traces"])
    fixed = retest(trials=trials, scale=scale, n_per_class=n_per_class, seed=seed)

    probe = probe_report(ds["traces"], extra_probe)          # before the P-256 bench resets the clock
    environment = describe_timing_host()

    holdout = {
        "split": "temporal: nửa đầu của lần đo là train (học ngưỡng), nửa sau là holdout (chấm điểm)",
        "note": "nhãn của nửa holdout không bao giờ được dùng để học ngưỡng",
        "vuln": _holdout_block(ds["traces"], bits),
        "ct": _holdout_block(ds_ct["traces"], bits),
    }
    p256 = run_control(n_per_class=p256_n_per_class, trials=p256_trials, seed=seed,
                       zero_msb_bits_list=p256_zero_msb_bits)

    run_dir = new_run_dir(runs_root / "track-f")
    files = {
        "environment.json": environment,
        "probe.json": probe,
        "collection.json": ds["collection_manifest"],
        "analysis.json": analysis,
        "collection_ct.json": ds_ct["collection_manifest"],
        "analysis_ct.json": analysis_ct,
        "fixed_retest.json": fixed,
        "holdout.json": holdout,
        "p256_control.json": p256,
    }
    for name, doc in files.items():
        (run_dir / name).write_text(json.dumps(doc, indent=2) + "\n")
    return {"run_dir": str(run_dir), "files": sorted(files), "n_traces": len(ds["traces"]),
            "n_traces_ct": len(ds_ct["traces"]), "truth_dir": str(truth_dir)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lab.track_f.experiments.evidence_run")
    ap.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs")
    ap.add_argument("--truth-root", type=Path, default=REPO_ROOT / "runtime" / "truth")
    ap.add_argument("--n-per-class", type=int, default=200)
    ap.add_argument("--scale", type=int, default=1000)
    ap.add_argument("--trials", type=int, default=50)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--p256-n-per-class", type=int, default=100)
    ap.add_argument("--p256-trials", type=int, default=30)
    ap.add_argument("--p256-zero-msb-bits", type=int, nargs="+", default=[1, 128])
    ap.add_argument("--extra-probe-json", type=Path, default=None,
                    help="verbatim JSON of a probe run built with another compiler (e.g. the host's own gcc)")
    args = ap.parse_args(argv)
    extra = json.loads(args.extra_probe_json.read_text()) if args.extra_probe_json else None
    print(json.dumps(run_evidence(args.runs_root, args.truth_root, n_per_class=args.n_per_class,
                                  scale=args.scale, trials=args.trials, seed=args.seed,
                                  p256_n_per_class=args.p256_n_per_class, p256_trials=args.p256_trials,
                                  p256_zero_msb_bits=tuple(args.p256_zero_msb_bits),
                                  extra_probe=extra), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
