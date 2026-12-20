"""Track D nhánh P-256 (mục 1.a.5): CRT thật trên receiver P-256 thật.

Chạy cùng một bộ điểm bậc nhỏ (cache `lab/track_d/p256_small_order_points.json`, dò trên các đường cong
invalid THẬT cùng trường p của P-256) qua ba cấu hình receiver, dùng đúng kiến trúc oracle của Track D
(`lab/common/oracle_runner.py`: broker giữ khoá, solver là subprocess bị tẩy môi trường, chỉ nhận
accept/reject):

| nhãn | profile | validate | x_only | Ý nghĩa |
|---|---|---|---|---|
| `vulnerable_full_point` | `D_missing_validation` | off | off | bản lỗi, khoá dẫn từ cả điểm ⇒ đúng một residue/bậc |
| `vulnerable_x_only` | `D_missing_validation` | off | on | đúng hình dạng backend (`p256EcdhX`) ⇒ mơ hồ ±d |
| `fixed` | `fixed` | on | off | bản vá SEC-C01 ⇒ không rò residue nào |

Kết quả THẬT (số truy vấn, số residue, bậc mơ hồ, số bit phủ, phạm vi bit khoá suy ra) được ghi vào
`runs/track-d/<ts>/p256_crt.json`. Khoá đầy đủ KHÔNG suy ra được (`d = null`): tích các bậc nhỏ nhỏ hơn
rất nhiều so với `n` ≈ 2^256 — xem docs/adr/0014-track-d-real-p256-crt.md.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from lab.common.adapter import AdapterInfo
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint
from lab.common.oracle_runner import run_oracle_experiment
from lab.common.run_support import candidate_metrics, read_candidate, solver_detail
from lab.common.runner import RunConfig
from lab.evaluator.key_recovery import evaluate_key_recovery
from lab.track_d.p256_points import load_points, points_as_tuples
from lab.track_d.p256_receiver import P256, P256EcdhOracle

SOLVER = "lab.track_d.solver.solve_d_p256"

RECEIVERS = (
    ("vulnerable_full_point", "D_missing_validation", False, False),
    ("vulnerable_x_only", "D_missing_validation", False, True),
    ("fixed", "fixed", True, False),
)


class P256Target:
    """Adapter: receiver P-256 với một khoá tĩnh `d` từ OS CSPRNG (không suy từ seed — EV04).

    `prepare()` ghi khoá + fingerprint + Q vào truth (0700); `execute()` chỉ công bố Q và bộ điểm tấn
    công. Oracle do thực nghiệm dựng từ truth, không phải từ adapter.
    """

    def __init__(self) -> None:
        self.d: int | None = None

    def describe(self) -> AdapterInfo:
        return AdapterInfo("ecdh-invalid-curve-p256", P256.name, "synthetic", "lab-python", ["ecdh"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        self.d = 1 + secrets.randbelow(P256.n - 1)
        (truth_dir / "private_key").write_text(str(self.d))
        (truth_dir / "key_fingerprint").write_text(key_fingerprint(self.d))
        Qx, Qy = mul(P256, self.d, P256.G)
        (truth_dir / "public_key.json").write_text(
            json.dumps({"curve": P256.name, "Qx": str(Qx), "Qy": str(Qy)}))

    def execute(self, public_dir: Path) -> None:
        Qx, Qy = mul(P256, self.d, P256.G)
        (public_dir / "observations.jsonl").write_text(
            json.dumps({"type": "public_key", "curve": P256.name, "Qx": str(Qx), "Qy": str(Qy)}) + "\n")
        pts = [{"x": str(P[0]), "y": str(P[1]), "order": r} for P, r in points_as_tuples()]
        (public_dir / "points.json").write_text(json.dumps({"points": pts}))

    def collect(self) -> dict:
        return {"n_bits": P256.n.bit_length(), "attack_points": len(points_as_tuples())}

    def cleanup(self) -> None:
        self.d = None


def _read_d(truth_dir: Path) -> int:
    return int((truth_dir / "private_key").read_text())


def _run(label: str, profile: str, validate: bool, x_only: bool, runs_root: Path, truth_root: Path, *,
         seed: int, budget: float, max_queries: int) -> dict:
    cfg = RunConfig("D", profile, "synthetic", P256.name, seed, 1, budget, SOLVER,
                    params={"receiver": label, "x_only": x_only, "validate_point": validate})
    res = run_oracle_experiment(
        cfg, P256Target(),
        lambda td: P256EcdhOracle(_read_d(td), validate=validate, x_only=x_only),
        evaluate_key_recovery, runs_root=runs_root, truth_root=truth_root, max_queries=max_queries)

    cand = read_candidate(res.run_dir)
    cand_metrics = candidate_metrics(cand)
    metrics = json.loads((res.run_dir / "metrics.json").read_text())
    ev = json.loads((res.run_dir / "evaluation.json").read_text())
    detail = solver_detail(res.run_dir)
    return {
        "receiver": label,
        "profile": profile,
        "point_validation": "on" if validate else "off",
        "x_only": x_only,
        "run_id": res.run_id,
        "run_dir": str(res.run_dir),
        "status": res.status,
        "outcome": ev["outcome"],
        "oracle_queries": metrics["oracle_queries"],
        # A solver that wrote no candidate recovered nothing: 0 / None, never a KeyError.
        "residues_recovered": cand_metrics.get("candidates", 0),
        "ambiguous": detail.get("ambiguous", []),
        "rejected": detail.get("rejected", []),
        "modulus_covered": detail.get("modulus_covered"),
        "modulus_covered_bits": detail.get("modulus_covered_bits"),
        "d_mod_modulus": detail.get("d_mod_modulus"),
        "key_bits": detail.get("key_bits"),
        "key_bits_covered": detail.get("key_bits_covered"),
        "key_bits_remaining": detail.get("key_bits_remaining"),
        "candidates_in_range": detail.get("candidates_in_range"),
        "d": cand.get("d"),
        "breaks": "confidentiality_envelope",
        "not": "wallet_authorization",
    }


def _out_dir(runs_root: Path) -> Path:
    from lab.common.paths import new_run_dir

    return new_run_dir(runs_root / "track-d")


def run_p256(runs_root: Path, truth_root: Path, *, seed: int = 1, budget: float = 300.0,
             max_queries: int = 100000) -> dict:
    """Chạy cả ba receiver và ghi `runs/track-d/<ts>/p256_crt.json`."""
    sides = {
        label: _run(label, profile, validate, x_only, runs_root, truth_root,
                    seed=seed, budget=budget, max_queries=max_queries)
        for label, profile, validate, x_only in RECEIVERS
    }
    vuln = sides["vulnerable_full_point"]
    out = {
        "track": "D",
        "branch": "P-256 (mục 1.a.5)",
        "curve": {"name": P256.name, "p": str(P256.p), "a": str(P256.a), "b": str(P256.b),
                  "n": str(P256.n), "n_bits": P256.n.bit_length()},
        "receiver_model": ("receiver do repo tự viết (lab/track_d/p256_receiver.py, số học affine "
                           "lab/common/ec.py), mô phỏng services/backend/src/envelope/p256.ts — "
                           "KHÔNG phải thư viện sản xuất và KHÔNG phải backend chạy thật"),
        "attack_points": [
            {"order": int(e["order"]), "b_prime": e["b_prime"], "method": e["method"]}
            for e in load_points()
        ],
        "receivers": sides,
        "honest_scope": {
            "full_key_recovered": vuln["d"] is not None,
            "d": vuln["d"],
            "modulus_covered_bits": vuln["modulus_covered_bits"],
            "key_bits": vuln["key_bits"],
            "key_bits_remaining": vuln["key_bits_remaining"],
            "statement": (
                "Tích các bậc nhỏ tìm được chỉ phủ một phần của n ≈ 2^256: biết d mod M với "
                f"M ≈ 2^{vuln['modulus_covered_bits']}, còn lại ≈ 2^{vuln['key_bits_remaining']} ứng viên. "
                "Khôi phục đầy đủ d đòi hỏi modulus ≥ n. Đây KHÔNG phải bằng chứng phá được P-256."),
        },
    }
    out_dir = _out_dir(runs_root)
    (out_dir / "p256_crt.json").write_text(json.dumps(out, indent=2) + "\n")
    out["artifact"] = str(out_dir / "p256_crt.json")
    return out


def main(argv=None) -> int:
    """CLI entry point: `python -m lab.track_d.experiments.run_d_p256` writes `runs/track-d/<ts>/p256_crt.json`.

    `--runs-root` / `--truth-root` move every write out of the repo; `--max-queries` and `--budget`
    exist for a quick structural run (the committed artifact used the defaults).
    """
    import argparse

    from lab.common.environment import REPO_ROOT

    ap = argparse.ArgumentParser(prog="python -m lab.track_d.experiments.run_d_p256")
    ap.add_argument("--runs-root", type=Path, default=REPO_ROOT / "runs", help="where evidence goes (default: <repo>/runs)")
    ap.add_argument("--truth-root", type=Path, default=REPO_ROOT / "runtime" / "truth",
                    help="ground truth root (0700, never committed)")
    ap.add_argument("--seed", type=int, default=1, help="public run seed (the key itself is OS CSPRNG, EV04)")
    ap.add_argument("--budget", type=float, default=300.0, help="solver seconds per receiver")
    ap.add_argument("--max-queries", type=int, default=100000, help="oracle queries per receiver")
    args = ap.parse_args(argv)
    result = run_p256(args.runs_root, args.truth_root, seed=args.seed, budget=args.budget,
                      max_queries=args.max_queries)
    print(json.dumps({k: v for k, v in result.items() if k != "attack_points"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
