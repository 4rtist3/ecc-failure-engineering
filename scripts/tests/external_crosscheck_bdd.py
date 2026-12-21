#!/usr/bin/env python3
"""Đối chiếu THẬT solver Track E với công cụ ngoài `bdd-predicate` (Albrecht–Heninger), chạy thật.

Đợt 13 đã chạy `BreakingECDSAwithLLL` (`scripts/tests/external_crosscheck.py`, log
`docs/report/verification/external-crosscheck-2026-12-20.txt`). Bản đề xuất nêu **hai** công cụ ngoài, nên
tệp này đóng nốt công cụ còn lại mà **không sửa gì trong lab và không sửa script của đợt 13**:

1. sinh chữ ký synthetic bằng chính bộ ký của lab (`lab.track_e.hnp.biased_signatures`) — cùng đường cong,
   cùng mô hình rò rỉ `msb_zero`, cùng seed;
2. ghi đúng định dạng `klen h sig key` mà `ecdsa_hnp.ECDSASolver` đọc (xem `write_input`);
3. chạy công cụ ngoài ở tiến trình con qua `scripts/tests/bdd_predicate_runner.py`, tham số
   `-c <tên đường cong của thư viện ecdsa> -a <solver>`;
4. **xác minh độc lập** ứng viên bằng toán (`d·G == Q` trên đường cong) — không tin output của công cụ và
   không tin `d` của bộ ký; kết quả được phân loại trùng khoá thật / sai khoá / không trả về gì.

Artifact ghi ra chỉ chứa **fingerprint** (`true_d_fingerprint`, `candidate_fingerprint`,
`verified_fingerprint`), không chứa bản thân khoá riêng nào — kể cả khoá synthetic của bộ ký. Đuôi
stdout/stderr của công cụ ngoài được **che** (`redact`) trước khi ghi, vì `ecdsa_cli.py` in khoá ra stdout
(`Success. Secret key: 0x…`); phép kiểm `test_no_private_scalar_reaches_the_artifact` quét cả tài liệu JSON
tìm chuỗi hex dài, nên một chỗ rò rỉ mới sẽ đỏ ngay.

Đây là đối chiếu ở **mức solver**, không phải mức lattice: công cụ ngoài khử một chữ ký rồi dựng lattice
hiệu `(m+1)` chiều, còn lab dựng lattice Kannan với đường chéo `n²` (`lab/track_e/lattice.py`), nên hai bên
dùng hai cấu trúc khác nhau trên **cùng một instance**. `agree_with_lab` là sự **trùng khớp** (kể cả khi cả
hai cùng thất bại), KHÔNG phải số lần lab được xác nhận: số đó là `both_verified`.

Vì sao chỉ có mô hình `msb_zero`. `ECDSASolver` tự kiểm từng chữ ký bằng `verify_digest`, nên không thể
dịch `(R,S,Z)` như `encode_rows` của đợt 13 làm cho mô hình bit-cao/bit-thấp đã biết giá trị; và lattice của
nó giả định nonce nằm trọn trong `[0, 2^klen)`, tức phần bit cao bị rò rỉ phải **bằng 0**. Vì vậy `msb_known`
với giá trị khác 0, `lsb_known`, `window` và `linear` không biểu diễn được bằng định dạng này — đó là giới
hạn của công cụ ngoài, được ghi lại chứ không giấu.

Không có `fpylll` hoặc không có bản clone thì script in `external_status="unavailable"` kèm lý do và **thoát
0** (không giả vờ chạy). Script không gọi mạng: việc clone công cụ là của người chạy (`--tool-dir`).

Ví dụ (env có Sage 10.10 + fpylll + ecdsa + click, xem
`docs/report/verification/external-crosscheck-bdd-2026-12-21.txt`):

    python scripts/tests/external_crosscheck_bdd.py --tool-dir /work/bdd-predicate \\
        --workdir /work/run --out /work/run/result.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

# Chạy trên host không được ghi __pycache__ vào repo.
sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# `tool_commit` đọc commit của bản clone mà không cần `git`; dùng lại của đợt 13 thay vì chép thêm một bản.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from external_crosscheck import tool_commit  # noqa: E402

TOOL_NAME = "bdd-predicate"
TOOL_URL = "https://github.com/malb/bdd-predicate"
TOOL_ENTRY = Path("ecdsa_cli.py")
RUNNER = Path(__file__).resolve().with_name("bdd_predicate_runner.py")

# Tên đường cong trong D1 của lab -> tên mà `ECDSA.supported_curves()` của công cụ ngoài nhận
# (`ecdsa.curves.curves`, tra bằng `str.lower`). Chỉ ba đường cong này được dùng trong Track E.
EC_CURVE_NAME = {"secp256k1": "secp256k1", "P-256": "nist256p", "P-521": "nist521p"}

# `curve:zero_msb_bits:count`. Bảy cấu hình đầu là các cấu hình `msb_zero` mà
# `lab/track_e/experiments/lattice_profile.py` đang dùng (secp256k1 8 bit/48 chữ ký, P-256 8 bit/48,
# P-521 9 bit/80) cộng các mức "N thiếu" để có tỉ lệ thành công thật chứ không chỉ ca đẹp; cấu hình cuối
# là ca **thất bại có chủ đích** (20 chữ ký cho độ thiên lệch 4 bit), giống hàng cuối của bảng lattice profile.
DEFAULT_CONFIGS = [
    "secp256k1:8:48",
    "secp256k1:8:40",
    "secp256k1:8:32",
    "P-256:8:48",
    "P-256:8:40",
    "P-521:9:80",
    "P-521:9:64",
    "secp256k1:4:20",
]
DEFAULT_SEEDS = "1,2,3,4,5"
DEFAULT_SOLVER = "enum_pred"
#: Chỉ hai solver fpylll-only chạy được ở đây; `bkz-sieve` cần G6K, vốn không dựng được trên host này
#: (`kernel/simd.h` kéo `<immintrin.h>`), nên một lưới chạy nhầm solver ấy sẽ đỏ cả lưới vì lỗi stub.
SOLVERS = ("enum_pred", "bkz-enum")

#: Nhãn mà `ecdsa_cli.py` in kèm khoá; nhóm 1 của `_SECRET_KEY` là chính khoá (dùng để ĐỌC ứng viên).
_SECRET_KEY = re.compile(r"Secret key:\s*(0x[0-9a-fA-F]+)")
_SECRET_LABEL = re.compile(r"(Secret key:\s*)0x[0-9a-fA-F]+")
#: Mọi chuỗi hex dài đều bị che khi ghi artifact: khoá in ra stdout của công cụ ngoài có dạng
#: `0x` + 64 ký tự hex, và một regex chỉ nhắm vào đúng nhãn `Secret key:` sẽ bỏ sót một lần in khác.
_HEX_SCALAR = re.compile(r"0x[0-9a-fA-F]{32,}")
_REDACTED = "<redacted>"


def redact(text: str) -> str:
    """Che khoá riêng trong output của công cụ ngoài trước khi nó vào artifact.

    Hai lớp: nhãn `Secret key:` bị che kèm giá trị (kể cả khi giá trị ngắn, ví dụ `0x0`), rồi mọi chuỗi
    `0x` + từ 32 ký tự hex trở lên cũng bị che, nên một lần in không mang nhãn vẫn không lọt qua.
    """
    return _HEX_SCALAR.sub(_REDACTED, _SECRET_LABEL.sub(r"\1" + _REDACTED, text or ""))


def _sha256(path: Path) -> str | None:
    """sha256 của chính script sinh ra artifact (để một con số luôn truy được về đúng bản mã)."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def parse_config(spec: str) -> dict:
    parts = spec.split(":")
    if len(parts) != 3:
        raise argparse.ArgumentTypeError(f"cấu hình phải là curve:zero_msb_bits:count, nhận {spec!r}")
    curve, bits, count = parts
    if curve not in EC_CURVE_NAME:
        raise argparse.ArgumentTypeError(f"curve chỉ nhận {sorted(EC_CURVE_NAME)}, nhận {curve!r}")
    try:
        cfg = {"curve": curve, "zero_msb_bits": int(bits), "count": int(count)}
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"zero_msb_bits/count phải là số nguyên: {exc}") from exc
    # Một cấu hình suy biến sẽ giao cho công cụ ngoài một mô hình nó không biểu diễn được (bits <= 0) hoặc
    # một tệp rỗng (count < 2), rồi làm hỏng cả lưới vì một lỗi không phải của phép đo.
    if cfg["zero_msb_bits"] < 1:
        raise argparse.ArgumentTypeError(f"zero_msb_bits phải >= 1, nhận {cfg['zero_msb_bits']}")
    if cfg["count"] < 2:
        raise argparse.ArgumentTypeError(f"count phải >= 2, nhận {cfg['count']}")
    return cfg


def _as_text(value) -> str:
    """Chuỗi hoá output của tiến trình con, kể cả khi nó là bytes (trường hợp hết giờ)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def write_input(path: Path, c, sigs, Q, klen: int) -> None:
    """Đúng định dạng `klen h sig key` mà `ECDSASolver.__init__` mong đợi.

    `klen` là **độ dài bit của nonce** (`nbits − zero_msb_bits`), không phải số bit đã biết: lattice của
    công cụ ngoài đặt `w = 2^(klen−1)` làm tâm, tức nó giả định nonce nằm trọn trong `[0, 2^klen)`.
    `sig` là `r‖s`, `key` là `pubx‖puby`, mỗi phần đúng `baselen` byte và **không** có tiền tố `04`.
    """
    baselen = (c.n.bit_length() + 7) // 8
    w = baselen * 2
    lines = []
    for h, r, s in sigs:
        lines.append(" ".join([
            str(klen),
            format(h, f"0{w}x"),
            format(r, f"0{w}x") + format(s, f"0{w}x"),
            format(Q[0], f"0{w}x") + format(Q[1], f"0{w}x"),
        ]))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def probe(tool_dir: Path, python_exe: str) -> dict:
    """Công cụ ngoài có chạy được không: đủ bản clone, đủ Sage + fpylll + ecdsa + click, và runner nạp được nó."""
    entry = tool_dir / TOOL_ENTRY
    if not entry.is_file():
        return {"ok": False, "reason": f"không thấy {entry} — --tool-dir phải trỏ tới bản clone {TOOL_NAME}"}
    if not RUNNER.is_file():
        return {"ok": False, "reason": f"không thấy runner {RUNNER}"}
    code = (
        "import json; import sage.all, fpylll, ecdsa, click, multiprocessing_logging; "
        "print(json.dumps({'sage': sage.all.version(), 'fpylll': getattr(fpylll, '__version__', None), "
        "'ecdsa': getattr(ecdsa, '__version__', None), 'click': getattr(click, '__version__', None)}))"
    )
    try:
        proc = subprocess.run([python_exe, "-c", code], capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "reason": f"không chạy được {python_exe}: {type(exc).__name__}: {exc}"}
    if proc.returncode != 0:
        return {"ok": False, "reason": f"env của công cụ ngoài không đủ: {proc.stderr.strip()[-400:]}"}
    try:
        versions = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "reason": f"không đọc được phiên bản: {proc.stdout.strip()[-200:]!r}"}
    # Runner phải nạp được `ecdsa_cli.py` (tức phần né G6K có tác dụng); nếu không, mọi lần chạy sẽ hỏng.
    try:
        help_proc = subprocess.run([python_exe, str(RUNNER), str(tool_dir), "solve", "--help"],
                                   capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "reason": f"không chạy được runner: {type(exc).__name__}: {exc}"}
    if help_proc.returncode != 0:
        return {"ok": False, "reason": f"runner không nạp được công cụ: {help_proc.stderr.strip()[-400:]}"}
    return {"ok": True, "versions": versions}


def run_case(c, cfg: dict, seed: int, tool_dir: Path, workdir: Path, python_exe: str,
             timeout: float, solver: str) -> dict:
    from lab.common.ec import mul
    from lab.common.hashing import key_fingerprint
    from lab.track_e.hnp import biased_signatures
    from lab.track_e.lattice import hnp_from_msb, recover_hnp

    n = c.n
    bits, count = cfg["zero_msb_bits"], cfg["count"]
    started = time.perf_counter()
    d, Q, sigs = biased_signatures(c, count, bits, seed)
    sign_seconds = time.perf_counter() - started

    t, a, B = hnp_from_msb(c, sigs, bits)
    klen = n.bit_length() - bits
    # Tự kiểm: instance mà ta ghi ra phải đúng là HNP của lab, tức nonce khôi phục từ (t, a, d) phải là
    # nonce thật đã ký. Kiểm bằng phương trình ECDSA chứ không bằng cách tin lại chính mình.
    instance_ok = True
    hidden_ok = True
    for i, (h, r, s) in enumerate(sigs):
        k = (a[i] + t[i] * d) % n
        if (s * k - (h + r * d)) % n != 0:
            instance_ok = False
        R = mul(c, k, c.G)
        if R is None or R[0] % n != r:
            instance_ok = False
        if k >= B:
            hidden_ok = False

    stem = f"{c.name}-msbzero-b{bits}-n{count}-s{seed}"
    input_path = workdir / f"{stem}.txt"
    write_input(input_path, c, sigs, Q, klen)

    lab_started = time.perf_counter()
    lab_cand, lab_meta = recover_hnp(c, Q, t, a, B)
    lab_seconds = time.perf_counter() - lab_started
    lab_verified = lab_cand is not None and 0 < int(lab_cand) < n and mul(c, int(lab_cand), c.G) == Q

    row = {
        "config": dict(cfg),
        "seed": seed,
        "curve_bits": n.bit_length(),
        "klen": klen,
        "input": str(input_path),
        "instance_ok": instance_ok,
        "hidden_ok": hidden_ok,
        "sign_seconds": round(sign_seconds, 4),
        "true_d_fingerprint": key_fingerprint(d),
        "lab": {
            # Chỉ ghi fingerprint của ứng viên, không ghi bản thân khoá: cùng kỷ luật với đợt 13
            # (`true_d_fingerprint`, `verified_fingerprint`) — artifact công bố không bao giờ chứa khoá riêng.
            "candidate_fingerprint": None if lab_cand is None else key_fingerprint(int(lab_cand)),
            "verified_dG_eq_Q": bool(lab_verified),
            "matches_true_d": bool(lab_verified and int(lab_cand) == d),
            "seconds": round(lab_seconds, 4),
            "lattice_dim": (lab_meta or {}).get("lattice_dim"),
            "reduction": (lab_meta or {}).get("reductions"),
            "recentered": (lab_meta or {}).get("recentered"),
        },
        "external": None,
    }
    if not (instance_ok and hidden_ok):
        row["external"] = {"outcome": "invalid_instance",
                           "note": "tệp vào không dựng đúng instance HNP của lab"}
        row["agree_with_lab"] = None
        return row

    cmd = [python_exe, str(RUNNER), str(tool_dir), "solve",
           "-c", EC_CURVE_NAME[cfg["curve"]], "-a", solver, str(input_path)]
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        returncode, stdout, stderr, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        returncode, stdout, stderr, timed_out = None, _as_text(exc.stdout), _as_text(exc.stderr), True
    except OSError as exc:
        row["external"] = {"outcome": "tool_error", "cmd": cmd, "returncode": None, "seconds": None,
                           "n_candidates": 0, "n_verified_dG_eq_Q": 0, "verified_fingerprint": None,
                           "matches_true_d": False, "solver": solver,
                           "note": f"{type(exc).__name__}: {exc}"}
        row["agree_with_lab"] = None
        return row
    seconds = time.perf_counter() - started

    cands = []
    for m in _SECRET_KEY.finditer(stdout):
        value = int(m.group(1), 16)
        # `ecdsa_hnp` in `hex(key)` cả khi `test_key` thất bại, và `hex(False)` là `0x0`: đó là "không trả
        # về khoá nào", không phải một khoá sai, nên không được đếm thành ứng viên.
        if value == 0:
            continue
        if value not in cands:
            cands.append(value)
    verified = [k for k in cands if 0 < k < n and mul(c, k, c.G) == Q]
    if timed_out:
        outcome = "timeout"
    elif returncode != 0:
        outcome = "tool_error"
    elif not cands:
        outcome = "no_candidate"
    elif verified:
        outcome = "verified_match"
    else:
        outcome = "wrong_key"
    row["external"] = {
        "cmd": cmd,
        "returncode": returncode,
        "seconds": round(seconds, 4),
        # Che khoá: `ecdsa_cli.py` in khoá ra stdout, nên đuôi output phải đi qua `redact` trước khi ghi.
        "stdout_tail": redact(stdout.strip()[-300:]),
        "stderr_tail": redact(stderr.strip()[-300:]),
        "n_candidates": len(cands),
        "n_verified_dG_eq_Q": len(verified),
        "verified_fingerprint": key_fingerprint(verified[0]) if verified else None,
        "matches_true_d": bool(verified and verified[0] == d),
        "outcome": outcome,
        "solver": solver,
    }
    if timed_out:
        # Khoá có thể đã được in và xác minh, nhưng tiến trình không thoát trong giới hạn: ca ấy KHÔNG được
        # tính là thành công, và con số `n_verified_dG_eq_Q` ở đây chỉ là thông tin về những gì đã in ra.
        row["external"]["note"] = "tiến trình không thoát trong giới hạn; ứng viên in ra KHÔNG được tính" 
    row["agree_with_lab"] = bool(lab_verified) == (outcome == "verified_match")
    return row


def summarise(rows: list[dict]) -> dict:
    out = {}
    for row in rows:
        cfg = row["config"]
        key = f"{cfg['curve']}:msb_zero:bits={cfg['zero_msb_bits']}:N={cfg['count']}"
        bucket = out.setdefault(key, {"trials": 0, "verified_match": 0, "wrong_key": 0, "no_candidate": 0,
                                      "timeout": 0, "tool_error": 0, "invalid_instance": 0,
                                      "lab_recovered": 0, "agree_evaluated": 0, "agree_with_lab": 0,
                                      "both_verified": 0, "both_failed": 0,
                                      "external_only": 0, "lab_only": 0})
        bucket["trials"] += 1
        bucket[row["external"]["outcome"]] += 1
        lab_ok = bool(row["lab"]["verified_dG_eq_Q"])
        ext_ok = row["external"]["outcome"] == "verified_match"
        bucket["lab_recovered"] += int(lab_ok)
        # `agree_with_lab` là sự trùng khớp (kể cả cùng thất bại); `both_verified` mới là số lần hai bên
        # cùng khôi phục đúng khoá. `agree_evaluated` chỉ đếm những ca có giá trị so sánh.
        if row["agree_with_lab"] is not None:
            bucket["agree_evaluated"] += 1
            bucket["agree_with_lab"] += int(row["agree_with_lab"] is True)
        bucket["both_verified"] += int(lab_ok and ext_ok)
        bucket["both_failed"] += int((not lab_ok) and (not ext_ok))
        bucket["external_only"] += int(ext_ok and not lab_ok)
        bucket["lab_only"] += int(lab_ok and not ext_ok)
    for bucket in out.values():
        bucket["external_rate"] = round(bucket["verified_match"] / bucket["trials"], 4) if bucket["trials"] else None
        bucket["lab_rate"] = round(bucket["lab_recovered"] / bucket["trials"], 4) if bucket["trials"] else None
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Đối chiếu solver Track E với công cụ ngoài bdd-predicate.")
    ap.add_argument("--tool-dir", type=Path, default=None, help="bản clone bdd-predicate (có ecdsa_cli.py)")
    ap.add_argument("--out", type=Path, default=None, help="tệp JSON kết quả (mặc định: in ra stdout)")
    ap.add_argument("--workdir", type=Path, default=None,
                    help="nơi ghi tệp vào (mặc định: thư mục tạm; KHÔNG ghi vào repo)")
    ap.add_argument("--seeds", default=DEFAULT_SEEDS,
                    help=f"danh sách seed, cách nhau dấu phẩy (mặc định {DEFAULT_SEEDS})")
    ap.add_argument("--config", action="append", default=None, metavar="curve:zero_msb_bits:count",
                    help="cấu hình cần chạy (lặp lại được); mặc định là DEFAULT_CONFIGS trong script")
    ap.add_argument("--solver", default=DEFAULT_SOLVER, choices=SOLVERS,
                    help=f"solver của công cụ ngoài (mặc định {DEFAULT_SOLVER}; chỉ các solver liệt kê chạy được "
                         "trên host không dựng được G6K)")
    ap.add_argument("--timeout", type=float, default=3600.0, help="giới hạn giây cho MỖI lần chạy công cụ ngoài")
    ap.add_argument("--python", default=sys.executable, help="trình thông dịch chạy công cụ ngoài (env có Sage)")
    ap.add_argument("--tool-commit", default=None, help="ghi đè commit hash của bản clone (khi không có .git)")
    args = ap.parse_args(argv)

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    base = {
        "schema": "track-e-external-crosscheck-bdd/1",
        "generated_at_utc": now,
        "external_tool": {"name": TOOL_NAME, "url": TOOL_URL,
                          "tool_dir": str(args.tool_dir) if args.tool_dir else None,
                          "commit": args.tool_commit or (tool_commit(args.tool_dir) if args.tool_dir else None),
                          "runner": str(RUNNER)},
        "host": {"python": platform.python_version(), "platform": platform.platform(),
                 "machine": platform.machine()},
        "seeds": [int(x) for x in args.seeds.split(",") if x.strip()],
        "configs": [parse_config(s) for s in (args.config or DEFAULT_CONFIGS)],
        "solver": args.solver,
        "script_sha256": _sha256(Path(__file__).resolve()),
        "runner_sha256": _sha256(RUNNER),
        "model": "msb_zero",
        "model_limit": ("bdd-predicate tự kiểm từng chữ ký bằng verify_digest nên không dịch được (R,S,Z), và "
                        "`r = (kG).x` gắn r với nonce thật; lattice của nó giả định nonce nằm trọn trong "
                        "[0, 2^klen_i) cho TỪNG chữ ký, đặt tâm ở 2^(klen_i-1) và không có tham số dịch, nên chỉ "
                        "mô hình msb_zero biểu diễn được"),
        "failures_kept": True,
    }

    if args.tool_dir is None:
        doc = {**base, "external_status": "unavailable", "reason": "chưa truyền --tool-dir (bản clone công cụ ngoài)"}
    else:
        probe_res = probe(args.tool_dir, args.python)
        if not probe_res["ok"]:
            doc = {**base, "external_status": "unavailable", "reason": probe_res["reason"]}
        else:
            # Solver của lab (`recover_hnp`) cần `fpylll` trong CHÍNH tiến trình này, không chỉ trong env của
            # công cụ ngoài: thiếu nó thì đây là đường `unavailable` lịch sự, không phải một lưới chết dở.
            try:
                import fpylll  # noqa: F401
            except Exception as exc:  # noqa: BLE001
                doc = {**base, "external_status": "unavailable",
                       "reason": f"tiến trình chạy script thiếu fpylll cho solver của lab: {type(exc).__name__}: {exc}"}
                text = json.dumps(doc, indent=2, ensure_ascii=False, default=str) + "\n"
                if args.out is not None:
                    args.out.parent.mkdir(parents=True, exist_ok=True)
                    args.out.write_text(text, encoding="utf-8")
                else:
                    sys.stdout.write(text)
                return 0
            workdir = args.workdir or Path(tempfile.mkdtemp(prefix="track-e-bdd-"))
            workdir.mkdir(parents=True, exist_ok=True)
            from lab.common.curves import load_d1

            curves = load_d1()
            for cfg in base["configs"]:
                nbits = curves[cfg["curve"]].n.bit_length()
                if cfg["zero_msb_bits"] >= nbits:
                    raise SystemExit(f"zero_msb_bits={cfg['zero_msb_bits']} không nhỏ hơn độ dài bit của n "
                                     f"({nbits}) trên {cfg['curve']}")
            rows = []
            for cfg in base["configs"]:
                if cfg["curve"] not in curves:
                    raise SystemExit(f"curve không có trong D1: {cfg['curve']}")
                for seed in base["seeds"]:
                    row = run_case(curves[cfg["curve"]], cfg, seed, args.tool_dir, workdir,
                                   args.python, args.timeout, args.solver)
                    rows.append(row)
                    ext = row["external"]
                    print(f"[{cfg['curve']}/msb_zero/bits={cfg['zero_msb_bits']}/N={cfg['count']}/seed={seed}] "
                          f"lab={'ok' if row['lab']['verified_dG_eq_Q'] else 'no'} "
                          f"external={ext['outcome']} ({ext.get('seconds', '-')}s)", file=sys.stderr, flush=True)
            doc = {**base, "external_status": "ran", "versions": probe_res["versions"],
                   "workdir": str(workdir), "rows": rows, "summary": summarise(rows),
                   # Số khoá thật KHÁC NHAU trong lưới: `biased_signatures` rút `d` làm lần rút đầu của
                   # `random.Random(seed)`, nên `d` chỉ phụ thuộc (curve, seed) — các cấu hình cùng seed dùng
                   # chung một khoá và tỉ lệ theo cấu hình không độc lập.
                   "distinct_true_d_fingerprints": len({r["true_d_fingerprint"] for r in rows})}

    text = json.dumps(doc, indent=2, ensure_ascii=False, default=str) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"đã ghi {args.out} (external_status={doc['external_status']})", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
