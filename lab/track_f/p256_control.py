"""Track F: âm tính đối chứng trên backend P-256 (mục 1.b của docs/report/independent-review.md).

Cùng pipeline đo với target tổng hợp (thứ tự lớp cân bằng trộn theo seed, ước lượng min qua
`trials` lần lặp, đồng hồ ns, `analysis.analyze` + bộ phân loại held-out), nhưng target ở đây là
phép nhân vô hướng THẬT trên đường cong P-256 lấy từ `lab/common/curves.py::load_d1()`. Nonce do
pipeline chọn nên bit lớp chính là MSB nonce (cùng cách dựng nonce với
`translator.paired_signatures`), và mọi kết quả được đối chiếu với `lab/common/ec.py::mul` — một
implementation affine độc lập với OpenSSL.

Hai backend đo trên cùng một tập nonce:

* ``ct``  — `EC_POINT_mul` của OpenSSL (nhân vô hướng constant-time): implementation P-256 ĐÚNG,
  không rò timing — đây chính là âm tính đối chứng.
* ``nct`` — double-and-add cổ điển dựng từ `EC_POINT_dbl`/`EC_POINT_add`, rẽ nhánh theo bit nonce:
  implementation KHÔNG constant-time, chỉ dùng làm tham chiếu để chứng minh cùng pipeline này vẫn
  phát hiện được chênh timing thật trên số học P-256.

KHÔNG phải tái hiện CVE-2024-13176: không có build OpenSSL 3.0.15/3.0.16 ở đây, không trích khóa,
và vùng đo chỉ là phép nhân vô hướng (phần ghép r, s nằm ngoài vùng đo).
"""

import json
import random
import subprocess
from pathlib import Path

from lab.common.curves import Curve, load_d1
from lab.common.ec import mul
from lab.common.ecdsa import verify
from lab.common.environment import REPO_ROOT
from lab.common.hashing import message_hash, sha256_file
from lab.track_f.analysis import analyze
from lab.track_f.environment import calibrated_timer, compiler_command, set_calibrated_timer
from lab.track_f.experiments.collect_run import _balanced_bits
from lab.track_f.holdout import heldout_report
from lab.track_f.translator import identify_leak

BENCH_SRC = Path(__file__).resolve().parent / "probe" / "p256_nonce_bench.c"
BENCH_BIN = REPO_ROOT / "runtime" / "track_f" / "p256_nonce_bench"
NONCE_DIR = REPO_ROOT / "runtime" / "truth" / "track-f-p256"  # truth, never inside runs/
MODES = ("ct", "nct")


def compile_bench(src: Path = BENCH_SRC, out: Path = BENCH_BIN) -> Path:
    """Build the P-256 bench against the system libcrypto (same toolchain as the probe)."""
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(compiler_command().split() + ["-O2", "-o", str(out), str(src), "-lcrypto"],
                   check=True, capture_output=True, timeout=300)
    return out


def _run_json(exe: Path, *args: str) -> dict:
    out = subprocess.run([str(exe), *args], check=True, capture_output=True, text=True, timeout=600)
    return json.loads(out.stdout.strip().splitlines()[-1])


def bench_meta(binary: Path | None = None) -> dict:
    """libcrypto version + curve + counter actually used by the bench."""
    return _run_json(binary or compile_bench(), "meta")


def nonces_for_bits(bits: str, *, zero_msb_bits: int, seed: int, curve: Curve) -> list[int]:
    """One nonce per class bit, same construction as translator.paired_signatures: class 0 => the top
    `zero_msb_bits` bits of the nonce are zero (the biased subset), class 1 => they are not.
    `zero_msb_bits=1` makes the class bit EXACTLY the nonce MSB."""
    rng = random.Random(seed)
    band = 1 << (curve.n.bit_length() - zero_msb_bits)
    return [rng.randrange(1, band) if ch == "0" else rng.randrange(band, curve.n) for ch in bits]


def write_nonces(path: Path, nonces: list[int]) -> Path:
    """Nonces are the secret of this experiment: they only ever land in the (gitignored) truth dir."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{k:x}\n" for k in nonces))
    return path


def collect_p256(mode: str, bits: str, nonces: list[int], *, trials: int = 30,
                 binary: Path | None = None, nonce_path: Path | None = None) -> list[dict]:
    """Time k*G on P-256 for every nonce, min over `trials` — the probe's estimator, on real EC
    arithmetic. Rows carry the class bit and the measured affine x of k*G."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
    if len(bits) != len(nonces):
        raise ValueError("bits and nonces must have the same length")
    exe = binary or compile_bench()
    cal = calibrated_timer(exe)  # the traces are analysed with this binary's own clock calibration
    if cal:
        set_calibrated_timer(cal)
    path = write_nonces(nonce_path or NONCE_DIR / f"nonces-{mode}.hex", nonces)
    proc = subprocess.run([str(exe), mode, str(trials), str(path)], check=True, capture_output=True, text=True,
                          timeout=1800)
    rows = []
    for line in proc.stdout.splitlines():
        r = json.loads(line)
        i = int(r["trace_id"])
        rows.append({"trace_id": i, "bit": int(bits[i]), "ns": r["ns"], "x": int(r["x"], 16),
                     "timer_unit": "ns", "target": f"p256-{mode}", "trials": trials,
                     "error": r["ns"] <= 0})  # same fixed exclusion rule as collect_run
    if len(rows) != len(nonces):
        raise RuntimeError(f"bench returned {len(rows)} rows for {len(nonces)} nonces")
    return rows


def _msg_hash(c: Curve, i: int) -> int:
    return message_hash(f"track-f-p256-sig-{i}".encode(), c.n)


def verify_points(curve: Curve, nonces: list[int], rows: list[dict]) -> dict:
    """Independent check: every measured x(k*G) must equal lab/common/ec.py's affine k*G.

    A nonce whose k*G is the point at infinity has no affine x to compare (k ≡ 0 mod n): that row is
    counted as a mismatch — the check cannot pass for it — never skipped silently.
    """
    bad = []
    for r in rows:
        ref = mul(curve, nonces[r["trace_id"]], curve.G)
        if ref is None or ref[0] != r["x"]:
            bad.append(r["trace_id"])
    return {"checked": len(rows), "mismatches": len(bad), "ok": not bad,
            "reference": "lab/common/ec.py::mul (affine, independent of libcrypto)"}


def verify_signatures(curve: Curve, nonces: list[int], rows: list[dict], *, seed: int = 1,
                      sample: int = 6) -> dict:
    """The measured x(k*G) must be usable as an ECDSA r: assemble (r, s) from it and verify."""
    rng = random.Random(seed)
    d = 1 + rng.randrange(1, curve.n - 1)
    Q = mul(curve, d, curve.G)
    idx = [int(i * (len(rows) - 1) / max(1, sample - 1)) for i in range(min(sample, len(rows)))]
    ok = 0
    for i in idx:
        row = rows[i]
        k = nonces[row["trace_id"]]  # the nonce of THIS row, not of row number i
        r = row["x"] % curve.n
        z = _msg_hash(curve, i)
        try:
            s = pow(k, -1, curve.n) * (z + r * d) % curve.n
        except ValueError:
            continue  # k ≡ 0 (mod n): no inverse, so no signature exists — counted as not verified
        ok += bool(r and s and verify(curve, Q, z, r, s))
    return {"checked": len(idx), "verified": ok, "ok": ok == len(idx),
            "note": "lab key d (never written to any artifact); r comes from the MEASURED k*G"}


def run_control(*, n_per_class: int = 100, trials: int = 30, seed: int = 1,
                zero_msb_bits_list: tuple[int, ...] = (1, 128), modes: tuple[str, ...] = MODES,
                curve: Curve | None = None, binary: Path | None = None,
                nonce_dir: Path | None = None) -> dict:
    """Measure every backend on every nonce distribution; no nonce value is part of the report."""
    c = curve or load_d1()["P-256"]
    exe = binary or compile_bench()
    bits = _balanced_bits(n_per_class, seed)
    nonce_dir = nonce_dir or NONCE_DIR
    report = {
        "what": "P-256 scalar-multiplication timing, class bit = nonce top band (negative control)",
        "curve": c.name, "order_bits": c.n.bit_length(),
        "timed_region": "k*G on P-256 only (r/s assembly and hashing are outside the timed region)",
        "order": "balanced classes shuffled deterministically from seed",
        "seed": seed, "trials": trials, "n_per_class": n_per_class, "n_traces": len(bits),
        "exclusions": ["ns<=0"],
        "backend_meta": bench_meta(exe),
        "timer": calibrated_timer(exe),
        "measurements": [],
    }
    for zmb in zero_msb_bits_list:
        nonces = nonces_for_bits(bits, zero_msb_bits=zmb, seed=seed, curve=c)
        path = write_nonces(nonce_dir / f"nonces-{zmb}.hex", nonces)
        entry = {
            "zero_msb_bits": zmb,
            "class_definition": (f"class 0 = nonce with its top {zmb} bit(s) zero; class 1 = otherwise"
                                 + (" (exactly the nonce MSB)" if zmb == 1 else "")),
            "nonces_sha256": sha256_file(path),
            "backends": {},
        }
        per_mode_rows = {}
        for mode in modes:
            rows = collect_p256(mode, bits, nonces, trials=trials, binary=exe, nonce_path=path)
            per_mode_rows[mode] = rows
            entry["backends"][mode] = {
                "n": len(rows), "n_excluded": sum(1 for r in rows if r["error"]),
                "analysis": analyze(rows),
                "holdout": heldout_report(rows, bits, mode="unlabeled"),
                "translator_gate": identify_leak(rows, bits),
            }
        ref_mode = "ct" if "ct" in per_mode_rows else modes[0]
        ref_rows = per_mode_rows[ref_mode]
        entry["backend_agreement"] = {
            m: all(a["x"] == b["x"] for a, b in zip(ref_rows, rows))
            for m, rows in per_mode_rows.items() if m != ref_mode
        }
        entry["point_check"] = verify_points(c, nonces, ref_rows)
        entry["signature_check"] = verify_signatures(c, nonces, ref_rows, seed=seed)
        report["measurements"].append(entry)
    return report
