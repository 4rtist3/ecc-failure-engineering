#!/usr/bin/env python3
"""Đối chiếu THẬT solver Track E với công cụ ngoài BreakingECDSAwithLLL (chạy thật, xác minh bằng toán).

`lab/track_e/crosscheck.py` báo `external_status="unavailable"` vì hai công cụ ngoài mà bản đề xuất nêu
(`bdd-predicate`, `BreakingECDSAwithLLL`) không được vendor và lab chạy offline. Script này đóng một phần
khoảng trống đó mà **không sửa gì trong lab**:

1. sinh chữ ký synthetic bằng chính bộ ký của lab (`lab.track_e.leak_models.sign_msb_known` /
   `sign_lsb_known`) — cùng curve, cùng mô hình rò rỉ, cùng seed;
2. dựng đúng instance HNP mà lab dựng (`leak_models.hnp_from_window`) rồi mã hoá instance ấy sang định dạng
   CSV `tx,R,S,Z,pub` mà `ecdsa_break.io.load_csv` của công cụ ngoài đọc (xem `encode_rows`);
3. chạy công cụ ngoài ở tiến trình con (`python -m ecdsa_break <csv> <B> <limit> --order <n>`);
4. **xác minh độc lập** từng ứng viên bằng toán (`d·G == Q` trên đường cong) — không tin output của công cụ,
   và cũng không tin `d` của bộ ký: kết quả được phân loại trùng khoá thật / sai khoá / không trả về gì.

Chạy trên host không có `fpylll` hoặc không có bản clone công cụ ngoài thì script in
`external_status="unavailable"` kèm lý do và **thoát 0** (không giả vờ chạy). Script không gọi mạng: việc
clone công cụ là của người chạy (`--tool-dir`).

Ví dụ (image tạm có Python + fpylll + olll, xem docs/report/verification/external-crosscheck-2026-12-20.txt):

    python scripts/tests/external_crosscheck.py --tool-dir /work/tool --workdir /work/run --out /work/run/result.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

# Chạy trên host không được ghi __pycache__ vào repo (script này chỉ được tạo đúng hai tệp).
sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

TOOL_NAME = "BreakingECDSAwithLLL"
TOOL_URL = "https://github.com/daedalus/BreakingECDSAwithLLL"
TOOL_ENTRY = Path("src") / "ecdsa_break" / "__main__.py"
# `curve:model:known_bits:count`. Mặc định lấy đúng các cấu hình lab đang dùng cho mô hình rò rỉ này
# (`lab/tests/test_leak_models.py`: 248 bit đã biết / 10 chữ ký trên secp256k1, 24 bit / 8 chữ ký trên
# toy32) và tham số của `lab/track_e/crosscheck.py` (128 bit / 5 chữ ký), cộng các mức "N thiếu" để có tỉ
# lệ thành công thật chứ không chỉ ca đẹp. Số chiều lattice của công cụ ngoài là N+1 và phép rút gọn của nó
# là LLL thuần Python (olll) nên chỉ những cấu hình N nhỏ mới chạy nổi — xem tệp log đo đạc.
DEFAULT_CONFIGS = [
    "secp256k1:msb_known:248:10",
    "secp256k1:msb_known:248:2",
    "secp256k1:lsb_known:248:10",
    "secp256k1:lsb_known:248:2",
    "secp256k1:msb_known:128:5",
    "secp256k1:msb_known:128:3",
    "secp256k1:msb_known:128:2",
    "toy32:msb_known:24:8",
]
DEFAULT_SEEDS = "1,2,3,4,5"


def _git_dir(root: Path) -> Path | None:
    """Thư mục `.git` của bản clone (kể cả khi `.git` là tệp trỏ đi nơi khác)."""
    g = root / ".git"
    if g.is_dir():
        return g
    if g.is_file():
        try:
            txt = g.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if txt.startswith("gitdir:"):
            return Path(txt.split(":", 1)[1].strip())
    return None


def tool_commit(tool_dir: Path) -> str | None:
    """Commit hash của bản clone, đọc thẳng `.git` (không cần `git`, không đổi trạng thái gì)."""
    git_dir = _git_dir(tool_dir)
    if git_dir is None:
        return None
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not head.startswith("ref:"):
        return head or None
    ref = head.split(":", 1)[1].strip()
    try:
        return (git_dir / ref).read_text(encoding="utf-8").strip() or None
    except OSError:
        pass
    try:
        for line in (git_dir / "packed-refs").read_text(encoding="utf-8").splitlines():
            if not line.startswith("#") and line.split()[-1:] == [ref]:
                return line.split()[0]
    except (OSError, IndexError):
        return None
    return None


def probe(tool_dir: Path, python_exe: str) -> dict:
    """Công cụ ngoài có chạy được không: đủ bản clone, đủ fpylll (cho lab lẫn công cụ) và olll."""
    entry = tool_dir / TOOL_ENTRY
    if not entry.is_file():
        return {"ok": False, "reason": f"không thấy {entry} — --tool-dir phải trỏ tới bản clone {TOOL_NAME}"}
    try:
        import fpylll  # noqa: F401  (lab.track_e.lattice cần nó)
    except Exception as exc:  # noqa: BLE001 — mọi lỗi import đều là "không chạy được"
        return {"ok": False, "reason": f"thiếu fpylll trong tiến trình driver ({type(exc).__name__}: {exc})"}
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(tool_dir / "src"), env.get("PYTHONPATH", "")) if p)
    code = (
        "import json, importlib.metadata as md; import ecdsa_break, fpylll; "
        "print(json.dumps({'tool': ecdsa_break.__version__, 'fpylll': getattr(fpylll, '__version__', None), "
        "'olll': md.version('olll')}))"
    )
    try:
        proc = subprocess.run([python_exe, "-c", code], capture_output=True, text=True, timeout=300, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "reason": f"không chạy được {python_exe}: {type(exc).__name__}: {exc}"}
    if proc.returncode != 0:
        return {"ok": False, "reason": f"công cụ ngoài không import được: {proc.stderr.strip()[-400:]}"}
    try:
        versions = json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "reason": f"không đọc được phiên bản công cụ: {proc.stdout.strip()[-200:]!r}"}
    return {"ok": True, "versions": versions, "env": env}


def parse_config(spec: str) -> dict:
    parts = spec.split(":")
    if len(parts) != 4:
        raise argparse.ArgumentTypeError(f"cấu hình phải là curve:model:known_bits:count, nhận {spec!r}")
    curve, model, known_bits, count = parts
    if model not in ("msb_known", "lsb_known"):
        raise argparse.ArgumentTypeError(f"model chỉ nhận msb_known | lsb_known, nhận {model!r}")
    try:
        return {"curve": curve, "model": model, "known_bits": int(known_bits), "count": int(count)}
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"known_bits/count phải là số nguyên: {exc}") from exc


def encode_rows(c, sigs, high_vals, high_bits, low_vals, low_bits):
    """Mã hoá instance HNP của lab sang bộ `(R', S', Z')` mà công cụ ngoài đọc từ CSV.

    Công cụ ngoài chỉ dùng `t_i = R_i/S_i` và `a_i = Z_i/S_i` (mod n) và coi `k_i = a_i + t_i·d` là nhỏ,
    tức nó giả định nonce có **bit cao bằng 0**. Mô hình của lab là bit cao/thấp **đã biết giá trị** nên
    nonce thật không nhỏ; phải trừ phần đã biết trước (đúng phép biến đổi trong `hnp_from_window`):

        R' = R·inv(2^low)            S' = S            Z' = (h − off·S)·inv(2^low)   (mod n)

    với `off = V·2^(nb−high) + u`. Khi đó `R'/S' = t` và `Z'/S' = a` của lab, nên công cụ ngoài giải đúng
    instance mà lab giải — `S'` vẫn là chữ ký thật, chỉ `R'`/`Z'` bị dịch. Hàm trả về đúng các giá trị
    `hnp_from_window` tính để script tự kiểm lại phép mã hoá (không tin chính nó).
    """
    n = c.n
    nb = n.bit_length()
    inv_low = pow(1 << low_bits, -1, n) if low_bits > 0 else 1
    rows = []
    for (h, r, s), v, u in zip(sigs, high_vals, low_vals):
        off = ((v << (nb - high_bits)) if high_bits > 0 else 0) + u
        rows.append((r * inv_low % n, s % n, (h - off * s) * inv_low % n))
    return rows


def _as_text(value) -> str:
    """Chuỗi hoá output của tiến trình con, kể cả khi nó là bytes (trường hợp hết giờ)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def write_csv(path: Path, rows) -> None:
    """Đúng định dạng `tx,R,S,Z,pub` (hex không tiền tố) mà `ecdsa_break.io.load_csv` mong đợi."""
    lines = [f"1111,{r:064x},{s:064x},{z:064x},0000" for r, s, z in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_case(c, cfg: dict, seed: int, tool_dir: Path, workdir: Path, python_exe: str,
             timeout: float, use_bkz: bool) -> dict:
    from lab.common.ec import mul
    from lab.common.hashing import key_fingerprint
    from lab.track_e.leak_models import (
        hnp_from_window,
        recover_lsb_known,
        recover_msb_known,
        sign_lsb_known,
        sign_msb_known,
    )

    n = c.n
    model, known_bits, count = cfg["model"], cfg["known_bits"], cfg["count"]
    started = time.perf_counter()
    if model == "msb_known":
        d, Q, sigs, meta = sign_msb_known(c, count, known_bits, seed)
        high_vals, high_bits, low_vals, low_bits = meta["known_vals"], meta["known_bits"], [0] * len(sigs), 0
        lab_recover = lambda: recover_msb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])  # noqa: E731
    else:
        d, Q, sigs, meta = sign_lsb_known(c, count, known_bits, seed)
        high_vals, high_bits, low_vals, low_bits = [0] * len(sigs), 0, meta["known_vals"], meta["known_bits"]
        lab_recover = lambda: recover_lsb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])  # noqa: E731
    sign_seconds = time.perf_counter() - started

    t, a, B = hnp_from_window(c, sigs, high_vals, high_bits, low_vals, low_bits)
    rows = encode_rows(c, sigs, high_vals, high_bits, low_vals, low_bits)
    # Tự kiểm phép mã hoá: giá trị mà công cụ ngoài sẽ tính ra phải đúng bằng (t, a) của lab.
    instance_ok = all(r * pow(s, -1, n) % n == t[i] and z * pow(s, -1, n) % n == a[i]
                      for i, (r, s, z) in enumerate(rows))
    # Và instance phải đúng là HNP: với khoá thật, phần ẩn nằm trong [0, B).
    hidden_ok = all((a[i] + t[i] * d) % n < B for i in range(len(sigs)))
    b_param = B.bit_length() - 1  # công cụ ngoài lấy B = số bit ẩn (README: 176 ứng với thiên lệch 80 bit)

    stem = f"{c.name}-{model}-k{known_bits}-n{count}-s{seed}"
    csv_path = workdir / f"{stem}.csv"
    write_csv(csv_path, rows)

    lab_started = time.perf_counter()
    lab_cand, lab_meta = lab_recover()
    lab_seconds = time.perf_counter() - lab_started
    lab_verified = lab_cand is not None and 0 < int(lab_cand) < n and mul(c, int(lab_cand), c.G) == Q

    row = {
        "config": dict(cfg),
        "seed": seed,
        "curve_bits": n.bit_length(),
        "hidden_bits": b_param,
        "b_param": b_param,
        "csv": str(csv_path),
        "instance_ok": instance_ok,
        "hidden_ok": hidden_ok,
        "sign_seconds": round(sign_seconds, 4),
        "true_d_fingerprint": key_fingerprint(d),
        "lab": {
            "candidate": None if lab_cand is None else str(lab_cand),
            "verified_dG_eq_Q": bool(lab_verified),
            "matches_true_d": bool(lab_verified and int(lab_cand) == d),
            "seconds": round(lab_seconds, 4),
            "lattice_dim": (lab_meta or {}).get("lattice_dim"),
            "reduction": (lab_meta or {}).get("reductions"),
        },
        "external": None,
    }
    if not (instance_ok and hidden_ok):
        row["external"] = {"outcome": "invalid_instance",
                           "note": "phép mã hoá CSV của driver không dựng đúng instance HNP của lab"}
        row["agree_with_lab"] = None
        return row

    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(tool_dir / "src"), env.get("PYTHONPATH", "")) if p)
    cmd = [python_exe, "-m", "ecdsa_break", str(csv_path), str(b_param), str(count), "--order", str(n)]
    if use_bkz:
        cmd.append("--bkz")
    started = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=workdir)
        returncode, stdout, stderr, timed_out = proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        # `TimeoutExpired` giữ stdout/stderr ở dạng bytes kể cả khi đã yêu cầu text=True, nên phải tự giải mã
        # (nếu không, lần chạy hết giờ sẽ làm hỏng cả tệp JSON kết quả). Phần output đã in ra vẫn được giữ.
        returncode, stdout, stderr, timed_out = None, _as_text(exc.stdout), _as_text(exc.stderr), True
    except OSError as exc:
        row["external"] = {"outcome": "tool_error", "cmd": cmd, "note": f"{type(exc).__name__}: {exc}"}
        row["agree_with_lab"] = None
        return row
    seconds = time.perf_counter() - started

    cands = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = int(line, 16)
        except ValueError:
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
        "stderr_tail": stderr.strip()[-300:],
        "n_candidates": len(cands),
        "n_verified_dG_eq_Q": len(verified),
        "verified_fingerprint": key_fingerprint(verified[0]) if verified else None,
        "matches_true_d": bool(verified and verified[0] == d),
        "outcome": outcome,
        "bkz": bool(use_bkz),
    }
    row["agree_with_lab"] = bool(lab_verified) == (outcome == "verified_match")
    return row


def summarise(rows: list[dict]) -> dict:
    out = {}
    for row in rows:
        cfg = row["config"]
        key = f"{cfg['curve']}:{cfg['model']}:known_bits={cfg['known_bits']}:N={cfg['count']}"
        bucket = out.setdefault(key, {"trials": 0, "verified_match": 0, "wrong_key": 0, "no_candidate": 0,
                                      "timeout": 0, "tool_error": 0, "invalid_instance": 0,
                                      "lab_recovered": 0, "agree_with_lab": 0})
        bucket["trials"] += 1
        bucket[row["external"]["outcome"]] += 1
        bucket["lab_recovered"] += int(bool(row["lab"]["verified_dG_eq_Q"]))
        bucket["agree_with_lab"] += int(row["agree_with_lab"] is True)
    for bucket in out.values():
        bucket["external_rate"] = round(bucket["verified_match"] / bucket["trials"], 4) if bucket["trials"] else None
        bucket["lab_rate"] = round(bucket["lab_recovered"] / bucket["trials"], 4) if bucket["trials"] else None
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Đối chiếu solver Track E với công cụ ngoài BreakingECDSAwithLLL.")
    ap.add_argument("--tool-dir", type=Path, default=None, help="bản clone BreakingECDSAwithLLL (có src/ecdsa_break)")
    ap.add_argument("--out", type=Path, default=None, help="tệp JSON kết quả (mặc định: in ra stdout)")
    ap.add_argument("--workdir", type=Path, default=None,
                    help="nơi ghi CSV + JSON phụ trợ (mặc định: thư mục tạm; KHÔNG ghi vào repo)")
    ap.add_argument("--seeds", default=DEFAULT_SEEDS,
                    help=f"danh sách seed, cách nhau dấu phẩy (mặc định {DEFAULT_SEEDS})")
    ap.add_argument("--config", action="append", default=None, metavar="curve:model:known_bits:count",
                    help="cấu hình cần chạy (lặp lại được); mặc định là DEFAULT_CONFIGS trong script")
    ap.add_argument("--timeout", type=float, default=1800.0, help="giới hạn giây cho MỖI lần chạy công cụ ngoài")
    ap.add_argument("--python", default=sys.executable, help="trình thông dịch chạy công cụ ngoài")
    ap.add_argument("--bkz", action="store_true", help="thêm --bkz cho công cụ ngoài (mặc định: chỉ LLL)")
    ap.add_argument("--tool-commit", default=None, help="ghi đè commit hash của bản clone (khi không có .git)")
    args = ap.parse_args(argv)

    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    base = {
        "schema": "track-e-external-crosscheck/1",
        "generated_at_utc": now,
        "external_tool": {"name": TOOL_NAME, "url": TOOL_URL,
                          "tool_dir": str(args.tool_dir) if args.tool_dir else None,
                          "commit": args.tool_commit or (tool_commit(args.tool_dir) if args.tool_dir else None)},
        "host": {"python": platform.python_version(), "platform": platform.platform(),
                 "machine": platform.machine()},
        "seeds": [int(x) for x in args.seeds.split(",") if x.strip()],
        "configs": [parse_config(s) for s in (args.config or DEFAULT_CONFIGS)],
        "failures_kept": True,
    }

    if args.tool_dir is None:
        doc = {**base, "external_status": "unavailable", "reason": "chưa truyền --tool-dir (bản clone công cụ ngoài)"}
    else:
        probe_res = probe(args.tool_dir, args.python)
        if not probe_res["ok"]:
            doc = {**base, "external_status": "unavailable", "reason": probe_res["reason"]}
        else:
            workdir = args.workdir or Path(tempfile.mkdtemp(prefix="track-e-external-"))
            workdir.mkdir(parents=True, exist_ok=True)
            from lab.common.curves import load_d1

            curves = load_d1()
            rows = []
            for cfg in base["configs"]:
                if cfg["curve"] not in curves:
                    raise SystemExit(f"curve không có trong D1: {cfg['curve']}")
                for seed in base["seeds"]:
                    row = run_case(curves[cfg["curve"]], cfg, seed, args.tool_dir, workdir,
                                   args.python, args.timeout, args.bkz)
                    rows.append(row)
                    ext = row["external"]
                    print(f"[{cfg['curve']}/{cfg['model']}/k={cfg['known_bits']}/N={cfg['count']}/seed={seed}] "
                          f"lab={'ok' if row['lab']['verified_dG_eq_Q'] else 'no'} "
                          f"external={ext['outcome']} ({ext.get('seconds', '-')}s)", file=sys.stderr, flush=True)
            doc = {**base, "external_status": "ran", "versions": probe_res["versions"],
                   "workdir": str(workdir), "rows": rows, "summary": summarise(rows)}

    # `default=str` để một giá trị lạ nào đó (ví dụ bytes) không làm mất cả lần chạy sau khi đã đo xong.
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
