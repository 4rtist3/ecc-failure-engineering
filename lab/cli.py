"""Operator CLI.

  uv run python -m lab.cli run --track A --curve toy16 --solver rho --seed 1 --budget 30
  uv run python -m lab.cli sweep-a --bits 16,20,24 --trials 20
  # exhaustive solver is available for tiny toy curves: --solver exhaustive
"""

import argparse
import csv
import json
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.common.paths import next_run_name
from lab.common.runner import RunConfig, run_experiment

SOLVERS = {"bsgs": "lab.baselines.ecdlp.solve_bsgs", "rho": "lab.baselines.ecdlp.solve_rho",
           "exhaustive": "lab.baselines.ecdlp.solve_exhaustive"}


def _bits(value: str) -> list[int]:
    """`16,20,24` -> [16, 20, 24]; sai định dạng bị argparse chặn thay vì ném KeyError sâu trong target."""
    try:
        bits = [int(part.strip()) for part in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"--bits phải là các số nguyên cách nhau bởi dấu phẩy, nhận {value!r}") from exc
    if not bits or any(b <= 0 for b in bits):
        raise argparse.ArgumentTypeError(f"--bits phải là các số nguyên dương, nhận {value!r}")
    return bits


def _solvers(value: str) -> list[str]:
    """`bsgs,rho` -> danh sách solver đã kiểm; tên lạ bị argparse chặn thay vì ném KeyError trần."""
    solvers = [part.strip() for part in value.split(",")]
    unknown = [s for s in solvers if s not in SOLVERS]
    if unknown or not solvers:
        raise argparse.ArgumentTypeError(
            f"--solvers không hợp lệ: {', '.join(unknown) or '(rỗng)'}; chọn trong {', '.join(sorted(SOLVERS))}")
    return solvers


def _run_a(curve: str, solver: str, seed: int, budget: float, runs_root: Path, truth_root: Path):
    from lab.baselines.ecdlp.target import EcdlpToyTarget
    from lab.evaluator.key_recovery import evaluate_key_recovery

    cfg = RunConfig("A", "standard", "synthetic", curve, seed, 1, budget, SOLVERS[solver], {"solver": solver})
    return run_experiment(cfg, EcdlpToyTarget(), evaluate_key_recovery, runs_root=runs_root, truth_root=truth_root)


def _find_manifest(runs_root: Path, run_id: str) -> Path | None:
    """The manifest of a run, looked up by its `run_id` field OR by its directory name.

    `make cycle` stores a cycle as `runs/cycles/<D-ts>/` with a manifest whose run_id is
    `<D-ts>-<hash>`, so both the id the operator sees in the path and the one in the file must work.
    Ambiguities (the same id twice) are an error rather than a silent first match."""
    matches = []
    for mf in runs_root.rglob("manifest.json"):
        if mf.parent.name == run_id:
            matches.append(mf)
            continue
        try:
            data = json.loads(mf.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("run_id") == run_id:  # gốc là mảng/scalar thì bỏ qua, không crash
            matches.append(mf)
    if len(matches) > 1:
        raise SystemExit(f"run id {run_id!r} is ambiguous: " + ", ".join(str(m.parent) for m in matches))
    return matches[0] if matches else None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lab.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--track", required=True, choices=["A"])
    r.add_argument("--curve", required=True)
    r.add_argument("--solver", required=True, choices=sorted(SOLVERS))
    r.add_argument("--seed", type=int, required=True)
    r.add_argument("--budget", type=float, default=60.0)
    rep = sub.add_parser("report", help="print manifest + metrics + evaluation for a run id")
    rep.add_argument("--run-id", required=True)
    rep.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs")
    s = sub.add_parser("sweep-a")
    s.add_argument("--bits", type=_bits, default=[16, 20, 24])
    s.add_argument("--trials", type=int, default=20)
    s.add_argument("--solvers", type=_solvers, default=["bsgs", "rho"])
    s.add_argument("--budget", type=float, default=300.0)
    for p in (r, s):
        p.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs")
        p.add_argument("--truth-root", type=Path, default=REPO_ROOT / "runtime" / "truth")
    args = ap.parse_args(argv)

    if args.cmd == "report":
        mf = _find_manifest(args.runs_root, args.run_id)
        if mf is None:
            print(json.dumps({"error": "run not found", "run_id": args.run_id}))
            return 1
        run_dir = mf.parent
        out = {"manifest": json.loads(mf.read_text()), "path": str(run_dir)}
        for name in ("metrics.json", "evaluation.json", "analysis.json", "comparison.json", "cycle.json", "sweep.json"):
            p = run_dir / name
            if p.exists():
                out[name[:-5]] = json.loads(p.read_text())
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "run":
        res = _run_a(args.curve, args.solver, args.seed, args.budget, args.runs_root, args.truth_root)
        print(res.run_id, res.status, res.outcome)
        return 0 if res.status == "completed" else 1

    sweeps = args.runs_root / "sweeps"
    out_dir = sweeps / next_run_name(sweeps, prefix="A-")  # hai lần chạy trong cùng một giây không đè nhau
    out_dir.mkdir(parents=True)
    with open(out_dir / "summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bits", "solver", "trial", "run_id", "status", "outcome", "group_ops", "seconds"])
        for bits in args.bits:
            for solver in args.solvers:
                for trial in range(args.trials):
                    res = _run_a(f"toy{bits}", solver, trial, args.budget, args.runs_root, args.truth_root)
                    m = json.loads((res.run_dir / "metrics.json").read_text())
                    w.writerow([bits, solver, trial, res.run_id, res.status, res.outcome,
                                m.get("solver", {}).get("group_ops", ""), m.get("solver_seconds", "")])
                    f.flush()
    print(out_dir / "summary.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
