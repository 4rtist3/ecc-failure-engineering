"""Solver Track D nhánh P-256: thu thập residue `d mod r` qua oracle rồi ghép CRT.

Với mỗi điểm bậc nguyên tố r (trên một đường cong invalid thật cùng trường p của P-256), solver hỏi
oracle từng guess `g ∈ [0, r)` và ghi lại những guess được accept. Bậc nào có ĐÚNG một guess accept thì
ghim được `d mod r`; bậc nào có hai guess trở lên (mơ hồ ±d của receiver x-only) bị đánh dấu
`ambiguous` và KHÔNG BAO GIỜ đoán; bậc nào không có guess nào accept (receiver đã vá, từ chối điểm)
được ghi là `rejected`.

Phạm vi trung thực: tích các bậc nhỏ tìm được nhỏ hơn rất nhiều so với bậc nhóm `n` của P-256, nên
khoá đầy đủ KHÔNG suy ra được — `d` giữ `null` và artifact ghi rõ số bit phủ được. Khôi phục đầy đủ
`d` đòi hỏi modulus ≥ n (≈ 2^256), tức phải có điểm bậc lớn hơn rất nhiều so với những gì tìm được.

Chạy được cả hai kiểu:
- như solver subprocess của `lab/common/oracle_runner.py` (`--input <run_dir> --out candidate.json`),
  chỉ nhận `{"accept": bool}` qua `OracleChannel`;
- như thư viện (`collect_residues` + `summarize`) cho vòng lặp tương đương trong thử nghiệm.
"""

from __future__ import annotations

import argparse
import json
from math import log2, prod
from pathlib import Path

from lab.common.numtheory import crt
from lab.track_d.oracle_client import OracleBudgetExceeded, OracleChannel
from lab.track_d.p256_receiver import P256


def collect_residues(query, points) -> dict[int, list[int]]:
    """`points`: iterable `(P, r)`. Trả về `{bậc: [các guess được accept]}` (mỗi bậc một điểm)."""
    residues: dict[int, list[int]] = {}
    for P, r in points:
        if r in residues:
            raise ValueError(f"trùng bậc {r}: mỗi bậc chỉ dùng một điểm để CRT có modulus nguyên tố cùng nhau")
        residues[int(r)] = [g for g in range(int(r)) if query(P, g)]
    return residues


def summarize(residues: dict[int, list[int]], *, n: int = P256.n) -> dict:
    """CRT trên các bậc có đúng một hit; phần còn lại báo `ambiguous`/`rejected`, `d` giữ null khi chưa đủ.

    - đúng 1 hit  → ghim được `d mod r` (đưa vào CRT);
    - ≥ 2 hit     → `ambiguous` (mơ hồ ±d của receiver x-only) — KHÔNG đoán;
    - 0 hit       → `rejected` (receiver từ chối điểm, không rò gì).
    """
    good = {r: hits[0] for r, hits in sorted(residues.items()) if len(hits) == 1}
    ambiguous = sorted(r for r, hits in residues.items() if len(hits) > 1)
    rejected = sorted(r for r, hits in residues.items() if not hits)
    modulus = prod(good) if good else 1

    d: str | None = None
    d_mod_modulus: str | None = None
    if good:
        value, _ = crt([good[r] for r in good], [r for r in good])
        d_mod_modulus = str(value)
        if modulus >= n:
            d = str(value)

    covered_bits = log2(modulus) if modulus > 1 else 0.0
    return {
        "d": d,
        "metrics": {"candidates": len(good)},
        "detail": {
            "residues": {str(r): hits for r, hits in sorted(residues.items())},
            "ambiguous": ambiguous,
            "rejected": rejected,
            "modulus_covered": str(modulus),
            "modulus_covered_bits": round(covered_bits, 3),
            "d_mod_modulus": d_mod_modulus,
            "key_bits": n.bit_length(),
            "key_bits_covered": round(covered_bits, 3),
            "key_bits_remaining": round(n.bit_length() - covered_bits, 3),
            "candidates_in_range": str(-(-n // modulus)),
            "full_recovery_requires": "modulus ≥ n (≈ 2^256) — chưa đạt được với các bậc nhỏ tìm được",
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    pts = json.loads((Path(args.input) / "points.json").read_text())["points"]
    chan = OracleChannel()

    residues: dict[int, list[int]] = {}
    try:
        for p in pts:
            P, r = (int(p["x"]), int(p["y"])), int(p["order"])
            if r in residues:
                continue
            residues[r] = [g for g in range(r) if chan.query(P, g)]
    except OracleBudgetExceeded:
        pass

    Path(args.out).write_text(json.dumps(summarize(residues)))


if __name__ == "__main__":
    main()
