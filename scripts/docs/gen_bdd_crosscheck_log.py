#!/usr/bin/env python3
"""Sinh tệp log đối chiếu `bdd-predicate` (đợt 15) từ hai artifact `result.json` của lưới đo.

Không con số nào trong tệp log được gõ tay: mọi bảng và mọi tổng đều đọc từ `rows`/`summary` của hai
artifact mà `scripts/tests/external_crosscheck_bdd.py` đã ghi. Script đồng thời chép hai artifact (đã che
khoá riêng) vào `docs/report/verification/external-crosscheck-bdd-2026-12-21/` và viết `README.md` kèm
sha256, để một con số trong báo cáo luôn truy được về đúng tệp và đúng bản mã đã sinh ra nó.

Cách dùng (chạy trong env có Sage/fpylll, vì nó đọc lại `git` của bản clone):

    python scripts/docs/gen_bdd_crosscheck_log.py \\
        --bkz /tmp/opencode/w15/run-bkz/result.json \\
        --enum /tmp/opencode/w15/run-enum/result.json \\
        --tool-dir /tmp/opencode/w15/bdd-predicate
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
import subprocess
import sys
import textwrap
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
DRIVER = REPO_ROOT / "scripts" / "tests" / "external_crosscheck_bdd.py"
RUNNER = REPO_ROOT / "scripts" / "tests" / "bdd_predicate_runner.py"
LOG_NAME = "external-crosscheck-bdd-2026-12-21"
WIDTH = 110

#: Thứ tự cột của bảng theo cấu hình, và nhãn tiếng Việt của từng cột.
_COLUMNS = [
    ("trials", "ca"),
    ("verified_match", "khớp"),
    ("no_candidate", "không ứng viên"),
    ("wrong_key", "sai khoá"),
    ("timeout", "hết giờ"),
    ("tool_error", "lỗi công cụ"),
    ("lab_recovered", "lab đúng"),
    ("both_verified", "cùng đúng"),
    ("both_failed", "cùng thua"),
    ("external_only", "chỉ ngoài"),
    ("lab_only", "chỉ lab"),
]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _wrap(text: str, indent: str = "") -> str:
    """Xuống dòng ở `WIDTH` cột và GIỮ thụt đầu dòng sẵn có của từng đoạn."""
    out = []
    for para in text.split("\n"):
        if not para.strip():
            out.append("")
            continue
        lead = para[:len(para) - len(para.lstrip())]
        # `break_on_hyphens=False`: một đường dẫn không bao giờ bị bẻ giữa hai dấu gạch nối, vì bản ghi
        # đó sẽ không còn trỏ tới đúng tệp nữa.
        wrapped = textwrap.wrap(para.strip(), width=WIDTH, initial_indent=indent + lead,
                                subsequent_indent=indent + lead, break_on_hyphens=False)
        out.extend(wrapped or [indent + lead])
    return "\n".join(out)


def _git(tool_dir: Path, *args: str) -> str:
    try:
        proc = subprocess.run(["git", "-C", str(tool_dir), *args], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _totals(rows: list[dict]) -> dict:
    """Cộng các bộ đếm trên toàn lưới, tính lại từ `rows` chứ không chép `summary`."""
    keys = [k for k, _ in _COLUMNS]
    totals = {k: 0 for k in keys}
    totals["agree_with_lab"] = 0
    totals["agree_evaluated"] = 0
    for row in rows:
        ext = row["external"]["outcome"]
        lab_ok = bool(row["lab"]["verified_dG_eq_Q"])
        totals["trials"] += 1
        if ext in totals:
            totals[ext] += 1
        totals["lab_recovered"] += int(lab_ok)
        totals["both_verified"] += int(lab_ok and ext == "verified_match")
        totals["both_failed"] += int((not lab_ok) and ext != "verified_match")
        totals["external_only"] += int(ext == "verified_match" and not lab_ok)
        totals["lab_only"] += int(lab_ok and ext != "verified_match")
        if row.get("agree_with_lab") is not None:
            totals["agree_evaluated"] += 1
            totals["agree_with_lab"] += int(row["agree_with_lab"] is True)
    return totals


def _key_groups(doc: dict) -> list[tuple[tuple[str, ...], int]]:
    """`(tập đường cong, số fingerprint)` — đo trên chính artifact, không suy ra từ cơ chế sinh khoá."""
    by_fp: dict[str, set[str]] = {}
    for row in doc["rows"]:
        by_fp.setdefault(row["true_d_fingerprint"], set()).add(row["config"]["curve"])
    counts: dict[tuple[str, ...], int] = {}
    for curves in by_fp.values():
        key = tuple(sorted(curves))
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts.items())


def _solver_differences(bkz: dict, enum: dict) -> list[str]:
    """Những cấu hình mà hai solver cho kết quả khác nhau, đọc thẳng từ `summary` của hai artifact."""
    out = []
    for key in sorted(set(bkz["summary"]) & set(enum["summary"])):
        b, e = bkz["summary"][key], enum["summary"][key]
        if b["verified_match"] == e["verified_match"]:
            continue
        out.append(
            f"   Ở cấu hình `{key}`: `bkz-enum` khôi phục đúng {b['verified_match']}/{b['trials']} ca "
            f"(hết giờ {b['timeout']}, lỗi {b['tool_error']}), `enum_pred` khôi phục đúng "
            f"{e['verified_match']}/{e['trials']} ca (hết giờ {e['timeout']}, lỗi {e['tool_error']}), còn solver "
            f"của lab khôi phục đúng {b['lab_recovered']}/{b['trials']} ca.")
    return out


#: Hai hình dạng của một khoá riêng lọt vào artifact: chuỗi `0x` + từ 32 ký tự hex trở lên (đúng định dạng
#: `ecdsa_cli.py` in) và số thập phân dài. Fingerprint là 64 ký tự hex KHÔNG mang `0x` nên không khớp mẫu đầu,
#: nhưng nó vẫn là một chuỗi hex dài — nên nó được đếm RIÊNG (`bare`) thay vì gộp vào "0 chuỗi hex dài".
_SCALAR_HEX = re.compile(r"0x[0-9a-fA-F]{32,}")
_BARE_HEX = re.compile(r"(?<!0x)\b[0-9a-fA-F]{32,}\b")
_LONG_DECIMAL = re.compile(r"\d{30,}")


def _artifact_scalar_hits(path: Path) -> dict[str, int]:
    """Bốn con số đo trong chính tệp artifact đã commit — đo, không hứa.

    `prefixed` là chuỗi `0x` + từ 32 ký tự hex trở lên (định dạng khoá mà `ecdsa_cli.py` in), `bare` là chuỗi
    hex KHÔNG tiền tố dài từ 32 ký tự và không phải số thập phân thuần (số thập phân dài đếm ở `decimal`),
    `sha256` là số chuỗi `bare` dài đúng 64 ký tự, `decimal` là số thập phân từ 30 chữ số trở lên.
    """
    text = path.read_text(encoding="utf-8")
    bare = [m for m in _BARE_HEX.findall(text) if not m.isdigit()]
    return {"prefixed": len(_SCALAR_HEX.findall(text)),
            "bare": len(bare),
            "sha256": sum(1 for m in bare if len(m) == 64),
            "decimal": len(_LONG_DECIMAL.findall(text))}


def _absolute_paths(doc: dict) -> "Counter[str]":
    """Mọi chuỗi là đường dẫn tuyệt đối trong artifact (đếm theo số lần xuất hiện) — đo, không giả định."""
    found: "Counter[str]" = Counter()

    def walk(node) -> None:
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str) and node.startswith("/") and node.count("/") >= 2:
            found[node] += 1

    walk(doc)
    return found


def _path_inventory(doc: dict) -> list[tuple[str, int, int]]:
    """`(loại, số đường dẫn khác nhau, số lần xuất hiện)` — phân loại theo tiền tố đo được, không gõ tay."""
    tool_dir = str((doc.get("external_tool") or {}).get("tool_dir") or "")
    workdir = str(doc.get("workdir") or "")
    kinds: dict[str, list[int]] = {}
    for path, n in _absolute_paths(doc).items():
        if str(REPO_ROOT) and path.startswith(str(REPO_ROOT)):
            kind = "đường dẫn của chính repo này (`external_tool.runner`)"
        elif tool_dir and path.startswith(tool_dir):
            kind = "thư mục bản clone của công cụ ngoài"
        elif workdir and path.startswith(workdir):
            kind = "thư mục làm việc của lần chạy (tệp vào của từng ca)"
        elif path.endswith("/python"):
            kind = "trình thông dịch của env chạy (trong `rows[].external.cmd`)"
        else:
            kind = "khác"
        row = kinds.setdefault(kind, [0, 0])
        row[0] += 1
        row[1] += n
    return [(k, v[0], v[1]) for k, v in sorted(kinds.items())]


def _timeout_seconds(doc: dict):
    """`(nhỏ nhất, lớn nhất)` của `external.seconds` trên các ca hết giờ; `None` khi không có ca nào."""
    vals = [r["external"]["seconds"] for r in doc["rows"]
            if r["external"]["outcome"] == "timeout" and isinstance(r["external"].get("seconds"), (int, float))]
    return (min(vals), max(vals)) if vals else None


def _invalid_instances(doc: dict) -> int:
    return sum(1 for r in doc["rows"] if r["external"]["outcome"] == "invalid_instance")


def _config_rows(doc: dict) -> list[tuple[str, dict]]:
    return sorted(doc.get("summary", {}).items(), key=lambda kv: kv[0])


def _row_line(bucket: dict, cols: list[tuple[str, str]]) -> str:
    return " | ".join(f"{label} {bucket.get(col, 0)}" for col, label in cols)


def _table(doc: dict) -> list[str]:
    """Mỗi cấu hình hai dòng: kết quả của công cụ ngoài, rồi đối chiếu với lab.

    Một bảng ngang đủ cột sẽ vượt 118 cột, nên cột được chia thành hai dòng ngắn.
    """
    ext_cols = [c for c in _COLUMNS if c[0] in
                ("trials", "verified_match", "no_candidate", "wrong_key", "timeout", "tool_error")]
    lab_cols = [c for c in _COLUMNS if c[0] in
                ("lab_recovered", "both_verified", "both_failed", "external_only", "lab_only")]
    lines = []
    for key, bucket in _config_rows(doc):
        lines.append(f"   {key}")
        lines.append(_wrap("      " + _row_line(bucket, ext_cols)))
        lines.append(_wrap("      " + _row_line(bucket, lab_cols)))
    totals = _totals(doc["rows"])
    lines.append("   CỘNG")
    lines.append(_wrap("      " + _row_line(totals, ext_cols)))
    lines.append(_wrap("      " + _row_line(totals, lab_cols)))
    return lines


def _failure_notes(doc: dict, limit: int = 6) -> list[str]:
    """Những thông báo lỗi thật mà công cụ ngoài in ra (đã che khoá), để lời giải thích không phải suy đoán."""
    seen: dict[str, int] = {}
    for row in doc["rows"]:
        ext = row["external"]
        if ext["outcome"] not in ("tool_error", "timeout"):
            continue
        tail = (ext.get("stderr_tail") or ext.get("stdout_tail") or "").strip().splitlines()
        msg = tail[-1].strip() if tail else ext.get("note", "")
        if msg:
            seen[msg] = seen.get(msg, 0) + 1
    out = []
    for msg, n in sorted(seen.items(), key=lambda kv: -kv[1])[:limit]:
        out.append(_wrap(f"      {n} ca: {msg[:200]}", ""))
    return out


def build(bkz: dict, enum: dict, tool_dir: Path, json_dir: Path, timeout: float) -> str:
    tool = bkz["external_tool"]
    versions = bkz.get("versions", {})
    host = bkz["host"]
    commit = tool.get("commit") or _git(tool_dir, "rev-parse", "HEAD")
    tree = _git(tool_dir, "rev-parse", "HEAD^{tree}")
    dirty = _git(tool_dir, "status", "--porcelain")
    tb, te = _totals(bkz["rows"]), _totals(enum["rows"])
    keys_b = len({r["true_d_fingerprint"] for r in bkz["rows"]})
    keys_e = len({r["true_d_fingerprint"] for r in enum["rows"]})

    parts: list[str] = []
    parts.append(f"ĐỐI CHIẾU CÔNG CỤ NGOÀI CHO SOLVER TRACK E (HNP) — bdd-predicate — ngày 2026-12-21")
    parts.append(_wrap(
        "Tệp này là bản ghi đo đạc thô của một phép thử có thể thất bại, viết bằng văn bản thuần, mỗi dòng "
        "không quá 118 cột. Nó KHÔNG dùng tiêu đề markdown, nên không được trích dẫn theo kiểu \"mục N của "
        "tệp này\". Hai artifact JSON thô (đã che khoá riêng) được commit ở "
        f"`docs/report/verification/{LOG_NAME}/`."))

    parts.append("")
    parts.append("1. Mục tiêu và phạm vi")
    parts.append(_wrap(
        "Bản đề xuất nêu hai công cụ ngoài để đối chiếu solver Track E: BreakingECDSAwithLLL (đã chạy thật ở "
        "đợt 13, log `docs/report/verification/external-crosscheck-2026-12-20.txt`) và bdd-predicate (chưa "
        "chạy cho tới đợt này). Lần chạy này đóng công cụ còn lại: nó sinh chữ ký synthetic bằng chính bộ ký "
        "của lab (`lab.track_e.hnp.biased_signatures`), ghi đúng định dạng `klen h sig key` mà "
        "`ecdsa_hnp.ECDSASolver` đọc, chạy công cụ ngoài ở tiến trình con, rồi xác minh ứng viên bằng toán "
        "(`d·G == Q` trên đường cong). Không sửa tệp nào có sẵn trong lab; `lab/track_e/crosscheck.py` vẫn trả "
        "`external_status=\"unavailable\"` vì nó mô tả lab chạy offline, không mô tả lần chạy ngoài lab này."))

    parts.append("")
    parts.append("2. Công cụ ngoài")
    parts.append(_wrap(f"   URL          : {tool['url']}"))
    parts.append(_wrap(f"   commit       : {commit}"))
    parts.append(_wrap(f"   tree         : {tree}"))
    parts.append(_wrap(f"   bản clone    : {tool.get('tool_dir')} (NGOÀI repo)"))
    parts.append(_wrap(
        "   trạng thái   : KHÔNG chỉnh sửa tệp nào — `git status --porcelain` "
        f"{'rỗng' if not dirty else 'KHÔNG rỗng: ' + dirty[:120]}"))
    parts.append(_wrap(
        "   cách gọi     : `ecdsa_cli.py solve -c <đường cong> -a <solver> <tệp vào>` qua "
        "`scripts/tests/bdd_predicate_runner.py`"))
    parts.append(_wrap(
        "   G6K          : không dựng được trên host aarch64 này, nên runner đặt một mô-đun `g6k` giả vào "
        "`sys.modules`; mọi lời gọi sàng đều ném lỗi. Chỉ hai solver fpylll-only chạy được: `enum_pred` và "
        "`bkz-enum`. Bằng chứng đã commit: `docs/report/verification/g6k-build-2026-12-21.txt` — lần dựng "
        "G6K duy nhất đã chạy dừng ở `aclocal-1.16: command not found` (host không có autotools), tức là "
        "trước bước biên dịch; thăm dò cùng ngày cho thấy `g++` 13.3.0 của host không biên dịch được một tệp "
        "kéo `<immintrin.h>`, mà `g6k-0.1.2/kernel/simd.h` dòng 7 kéo header ấy không điều kiện. Câu chữ "
        "trong docstring của driver và runner nói ngắn hơn (chỉ nêu `simd.h`); tệp log kia là bản ghi đầy "
        "đủ."))

    parts.append("")
    parts.append("3. Môi trường")
    parts.append(_wrap(f"   Sage         : {versions.get('sage')}"))
    parts.append(_wrap(f"   fpylll       : {versions.get('fpylll')}"))
    parts.append(_wrap(f"   ecdsa        : {versions.get('ecdsa')}"))
    parts.append(_wrap(f"   click        : {versions.get('click')}"))
    parts.append(_wrap(f"   Python       : {host['python']} (tiến trình chạy driver)"))
    parts.append(_wrap(f"   nền          : {host['platform']}, {host['machine']}"))
    parts.append(_wrap(f"   sinh lúc     : bkz-enum {bkz['generated_at_utc']}, enum_pred {enum['generated_at_utc']} (UTC)"))
    parts.append(_wrap(f"   script       : driver sha256 {bkz.get('script_sha256')}, runner sha256 "
                       f"{bkz.get('runner_sha256')}"))

    parts.append("")
    parts.append("4. Lưới đo")
    parts.append(_wrap(
        f"   {len(bkz['configs'])} cấu hình × {len(bkz['seeds'])} seed = {len(bkz['rows'])} ca cho mỗi solver, "
        f"mô hình rò rỉ `msb_zero`, giới hạn {timeout:g} giây mỗi ca (giá trị `--timeout` truyền vào lệnh chạy; "
        "artifact không ghi lại tham số này). Bảy cấu hình đầu là các cấu hình `msb_zero` mà "
        "`lab/track_e/experiments/lattice_profile.py` dùng cộng các mức thiếu chữ ký; cấu hình cuối "
        "(`secp256k1:4:20`) là ca thất bại có chủ đích."))
    parts.append(_wrap(
        "   Mỗi ca tự kiểm instance trước khi chạy: nonce khôi phục từ `(t, a, d)` phải là nonce đã ký "
        "(`instance_ok`) và phải nằm dưới `2^klen` (`hidden_ok`)."))

    for title, doc, totals, keys in (
        ("5. Kết quả lưới `bkz-enum`", bkz, tb, keys_b),
        ("6. Kết quả lưới `enum_pred`", enum, te, keys_e),
    ):
        parts.append("")
        parts.append(title)
        parts.append(_wrap(
            f"   {totals['trials']} ca; công cụ ngoài khôi phục đúng và được xác minh ở "
            f"{totals['verified_match']} ca; {totals['no_candidate']} ca không trả ứng viên; "
            f"{totals['wrong_key']} ca sai khoá; {totals['timeout']} ca hết giờ; "
            f"{totals['tool_error']} ca lỗi công cụ. Solver của lab khôi phục đúng ở "
            f"{totals['lab_recovered']} ca. Số khoá thật khác nhau trong lưới: {keys}."))
        parts.append("")
        parts.extend(_table(doc))
        parts.append("")
        notes = _failure_notes(doc)
        if notes:
            parts.append(_wrap("   Thông báo lỗi thật của công cụ ngoài (đuôi stderr/stdout đã che khoá):"))
            parts.extend(notes)

    parts.append("")
    parts.append(_wrap(
        f"   Hai solver chạy trên CÙNG một instance nhưng không cho cùng một kết quả: `bkz-enum` không ca nào hết "
        f"giờ hay lỗi ({tb['timeout']} hết giờ, {tb['tool_error']} lỗi), còn `enum_pred` hết giờ "
        f"{te['timeout']} ca và lỗi {te['tool_error']} ca. Ca hết giờ là ca tiến trình không thoát trong giới hạn "
        f"{timeout:g} giây; ứng viên nó in ra (nếu có) KHÔNG được tính. Ca `tool_error` là ca tiến trình con kết "
        "thúc bằng lỗi của môi trường trong tiến trình con — đuôi stderr đã che ghi "
        "`SystemError: calling remove_from_pari_stack() inside sig_on()`, tức là Sage/pari — chứ không phải một "
        "khoá sai, và cũng không được tính là khôi phục."))
    for line in _solver_differences(bkz, enum):
        parts.append(_wrap(line))
    parts.append("")
    parts.append("7. Đối chiếu với solver của lab")
    parts.append(_wrap(
        f"   bkz-enum: cùng đúng {tb['both_verified']}, cùng thua {tb['both_failed']}, chỉ công cụ ngoài đúng "
        f"{tb['external_only']}, chỉ lab đúng {tb['lab_only']}; trùng khớp {tb['agree_with_lab']}/"
        f"{tb['agree_evaluated']} ca được so sánh."))
    parts.append(_wrap(
        f"   enum_pred: cùng đúng {te['both_verified']}, cùng thua {te['both_failed']}, chỉ công cụ ngoài đúng "
        f"{te['external_only']}, chỉ lab đúng {te['lab_only']}; trùng khớp {te['agree_with_lab']}/"
        f"{te['agree_evaluated']} ca được so sánh."))
    parts.append(_wrap(
        "   `agree_with_lab` là sự TRÙNG KHỚP (kể cả khi cả hai cùng thất bại), không phải số lần lab được "
        "xác nhận; số đó là `both_verified`. Mọi ca công cụ ngoài đúng đều được xác minh bằng `d·G == Q` trên "
        "đường cong, không tin output của công cụ và không tin `d` của bộ ký."))
    parts.append(_wrap(
        "   Số khoá thật khác nhau nhỏ hơn số ca, và đây là lý do đo được chứ không phải suy đoán. "
        "`lab/track_e/hnp.py::biased_signatures` mở `rng = random.Random(seed)` rồi lấy `d = rng.randrange(1, n)` "
        "làm lần rút ĐẦU TIÊN, nên `d` không phụ thuộc `count` hay `zero_msb_bits`. `randrange(1, n)` rút "
        "`getrandbits((n-1).bit_length())` và chỉ rút lại khi ứng viên lớn hơn hoặc bằng `n-1`; secp256k1 và "
        "P-256 có cùng `(n-1).bit_length()` = 256, và ứng viên đầu của cả 5 seed đều nhỏ hơn cả hai `n-1`, "
        "nên hai đường cong nhận CÙNG một `d` cho mỗi seed, còn P-521 (`(n-1).bit_length()` = 521) nhận `d` "
        f"khác. Đo trên chính artifact, 40 ca chỉ mang {keys_b} fingerprint khác nhau: "
        + "; ".join(f"{n} khoá dùng chung cho {', '.join(curves)}" for curves, n in _key_groups(bkz))
        + ". Tỉ lệ theo cấu hình vì thế KHÔNG độc lập."))

    parts.append("")
    parts.append("8. Giới hạn của phép đối chiếu này")
    parts.append(_wrap(
        "   - Chỉ mô hình `msb_zero` biểu diễn được: `ECDSASolver` tự kiểm từng chữ ký bằng `verify_digest`, "
        "`r = (kG).x` gắn `r` với nonce thật, và lattice của nó giả định nonce nằm trọn trong `[0, 2^klen_i)` "
        "cho từng chữ ký, đặt tâm ở `2^(klen_i-1)` và không có tham số dịch. `msb_known` với giá trị khác 0, "
        "`lsb_known`, `window` và `linear` không biểu diễn được bằng định dạng này."))
    parts.append(_wrap(
        "   - Đây là đối chiếu ở mức SOLVER trên cùng một instance, không phải mức lattice: công cụ ngoài khử "
        "một chữ ký rồi dựng lattice hiệu `(m+1)` chiều, còn lab dựng lattice Kannan với đường chéo `n²`. "
        "Lattice của lab vì thế KHÔNG được xác nhận bởi lần chạy này."))
    parts.append(_wrap(
        "   - Lần chạy nằm NGOÀI lab (env micromamba dưới `/tmp`); `lab/track_e/crosscheck.py` vẫn trả "
        "`external_status=\"unavailable\"` và đó vẫn là mô tả đúng cho lab."))
    parts.append(_wrap(
        "   - Cột nào của bảng Track E cũng không được đo lại ở đây: lần chạy chỉ kiểm ứng viên khoá, đúng "
        "như lần chạy đợt 13."))

    parts.append("")
    parts.append("9. Artifact và kỷ luật khoá riêng")
    parts.append(_wrap(
        "   Artifact chỉ chứa fingerprint (`true_d_fingerprint`, `candidate_fingerprint`, "
        "`verified_fingerprint`). Đuôi stdout/stderr của công cụ ngoài đi qua `redact()` trước khi ghi, vì "
        "`ecdsa_cli.py` in khoá ra stdout. Phép kiểm `test_no_private_scalar_reaches_the_artifact` dựng một ca "
        "với công cụ giả in khoá rồi quét cả hàng JSON tìm chuỗi hex dài, nên một chỗ rò rỉ mới sẽ đỏ ngay."))
    parts.append(_wrap(
        "   Bản chạy đầu tiên của đợt này ghi khoá riêng thô vào artifact (ứng viên của lab và đuôi stdout); "
        "lỗi đó được sửa trước khi chạy lại, và MỌI con số trong tệp log này lấy từ bản chạy sau khi sửa."))

    parts.append("")
    parts.append("10. Truy nguồn")
    for name in ("bkz-enum", "enum_pred"):
        p = json_dir / name / "result.json"
        if p.is_file():
            parts.append(_wrap(f"   {name:10s}: `docs/report/verification/{LOG_NAME}/{name}/result.json` "
                               f"sha256 {_sha256(p)}"))
    parts.append(_wrap(f"   driver    : `scripts/tests/external_crosscheck_bdd.py` sha256 {_sha256(DRIVER)}"))
    parts.append(_wrap(f"   runner    : `scripts/tests/bdd_predicate_runner.py` sha256 {_sha256(RUNNER)}"))

    hex_hits = {name: _artifact_scalar_hits(json_dir / name / "result.json")
                for name in ("bkz-enum", "enum_pred")}
    secs = _timeout_seconds(enum)
    invalid = _invalid_instances(bkz) + _invalid_instances(enum)
    parts.append("")
    parts.append("11. Giới hạn đã biết của driver (giữ nguyên để không phá truy nguồn)")
    parts.append(_wrap(
        "   Các điểm dưới đây do rà soát độc lập của đợt 15 nêu ra. Không điểm nào làm sai một con số đã công bố, "
        "nhưng sửa chúng đòi sửa `scripts/tests/external_crosscheck_bdd.py` hoặc "
        "`scripts/tests/bdd_predicate_runner.py`, trong khi artifact ghi `script_sha256`/`runner_sha256` của "
        "chính bản mã đã chạy: sửa mà không chạy lại hai lưới (hàng giờ) sẽ làm mất truy nguồn. Vì thế chúng "
        "được ghi lại ở đây thay vì sửa."))
    parts.append(_wrap(
        "   - `redact()` chỉ che nhãn `Secret key:` và chuỗi `0x` + từ 32 ký tự hex trở lên; nó KHÔNG che số "
        "thập phân dài hay hex không tiền tố. Định dạng `ecdsa_cli.py` in ra là `0x…` nên không có rò rỉ thật: "
        "quét chính hai tệp artifact đã commit, "
        + "; ".join(f"`{name}/result.json` có {h['prefixed']} chuỗi `0x` + từ 32 ký tự hex trở lên, "
                    f"{h['bare']} chuỗi hex không tiền tố dài từ 32 ký tự (trong đó {h['sha256']} chuỗi dài đúng "
                    f"64 ký tự, tức vân tay sha256) và {h['decimal']} số thập phân từ 30 chữ số trở lên"
                    for name, h in hex_hits.items())
        + ". Vân tay là `sha256` của chuỗi thập phân của khoá (`lab/common/hashing.py::key_fingerprint`), không "
        "phải khoá; nhưng câu đếm ở trên phải nói rõ loại nào bằng 0, vì `redact()` không che loại không tiền tố."))
    parts.append(_wrap(
        "   - `--timeout` không được ghi vào artifact: con số ở mục 4 là tham số dòng lệnh của lần chạy, không "
        "đọc được từ JSON. Dấu vết còn lại trong artifact là `external.seconds` của các ca hết giờ: "
        + (f"từ {secs[0]:g} đến {secs[1]:g} giây." if secs else "lưới không có ca hết giờ nào.")))
    parts.append(_wrap(
        f"   - `summarise()` đếm ca `invalid_instance` vào `both_failed` dù ca ấy không có giá trị so sánh "
        f"(`agree_evaluated` không tăng). Hai lưới này có {invalid} ca `invalid_instance` nên không con số nào "
        "bị ảnh hưởng."))
    parts.append(_wrap(
        "   - `parse_config()` ném `argparse.ArgumentTypeError` đúng như thiết kế, nhưng `main()` gọi nó sau "
        "khi `argparse` đã xong, nên một `--config` sai in traceback và thoát mã 1 thay vì thoát mã 2. Hai lưới "
        "đã chạy dùng cấu hình mặc định hợp lệ."))
    parts.append(_wrap(
        "   - Mô-đun `g6k` giả từ chối ngay ở `__init__` mọi lớp nó định nghĩa, nhưng `usvp.py:768` gọi "
        "`Siever.MatGSO(A)` ở mức lớp: đường ấy ném `AttributeError` chứ không phải `RuntimeError`. Cả hai "
        "đều hỏng to tiếng, không đường nào chạy im lặng, và driver còn từ chối mọi solver ngoài hai solver "
        "fpylll-only trước khi chạy lưới, nên đường ấy không nằm trong hai lưới đã đo."))
    for name, doc in (("bkz-enum", bkz), ("enum_pred", enum)):
        inv = _path_inventory(doc)
        parts.append(_wrap(
            f"   - `{name}/result.json` ghi {sum(k[1] for k in inv)} đường dẫn tuyệt đối khác nhau của máy chạy "
            f"({sum(k[2] for k in inv)} lần xuất hiện), không chỉ `workdir`: "
            + "; ".join(f'{n} đường dẫn loại "{kind}" ({c} lần)' for kind, n, c in inv)
            + f"; `host.platform` = `{doc.get('host', {}).get('platform')}`."))
    parts.append(_wrap(
        "   Đó không phải bí mật — các tệp log đã commit của các đợt trước cũng ghi đường dẫn `/home/ubuntu/…` — "
        "nhưng chúng không tái sinh được trên máy khác, và không guard nào quét `docs/report/verification/`: "
        "`lab/tests/test_manifest.py` chỉ quét `evidence/` và mẫu `HOST_PATH` của nó không có `/tmp`. Chúng KHÔNG "
        "được che lại ở đây: artifact phải trùng từng byte với tệp driver đã ghi, vì `script_sha256`/"
        "`runner_sha256` là truy nguồn của chính hai lưới này; che đường dẫn sau lần chạy sẽ biến tệp đã commit "
        "thành một bản khác với bản đo. Artifact của đợt 13 chỉ chứa đường dẫn trong container (`/work/…`, "
        "`/usr/local/bin/python`) vì lần ấy chạy trong image."))
    parts.append("")
    return "\n".join(parts) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Sinh log đối chiếu bdd-predicate từ hai artifact result.json.")
    ap.add_argument("--bkz", type=Path, required=True)
    ap.add_argument("--enum", type=Path, required=True)
    ap.add_argument("--tool-dir", type=Path, required=True)
    ap.add_argument("--timeout", type=float, required=True,
                    help="giá trị --timeout đã dùng khi chạy hai lưới (artifact không ghi lại tham số này)")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "docs" / "report" / "verification")
    args = ap.parse_args()

    bkz = json.loads(args.bkz.read_text(encoding="utf-8"))
    enum = json.loads(args.enum.read_text(encoding="utf-8"))
    for name, doc in (("bkz-enum", bkz), ("enum_pred", enum)):
        if doc.get("external_status") != "ran":
            raise SystemExit(f"{name}: external_status={doc.get('external_status')!r} — không phải một lần chạy thật")

    json_dir = args.out_dir / LOG_NAME
    for name, src in (("bkz-enum", args.bkz), ("enum_pred", args.enum)):
        dst = json_dir / name / "result.json"
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Chép NGUYÊN BYTE: tệp commit phải trùng từng byte với tệp driver đã ghi, nên không serialize lại.
        dst.write_bytes(src.read_bytes())

    log = args.out_dir / f"{LOG_NAME}.txt"
    log.write_text(build(bkz, enum, args.tool_dir, json_dir, args.timeout), encoding="utf-8")

    readme = json_dir / "README.md"
    lines = [
        f"# Artifact thô của lần đối chiếu `bdd-predicate` (đợt 15, ngày 2026-12-21)",
        "",
        "Hai tệp ở đây là đầu ra thô của `scripts/tests/external_crosscheck_bdd.py`, đã che khoá riêng",
        "(`redact()` trên đuôi stdout/stderr; ứng viên của lab chỉ ghi fingerprint). Tệp log diễn giải là",
        f"`docs/report/verification/{LOG_NAME}.txt`.",
        "",
        "| tệp | solver | ca | sha256 |",
        "|---|---|---|---|",
    ]
    for name, doc in (("bkz-enum", bkz), ("enum_pred", enum)):
        p = json_dir / name / "result.json"
        lines.append(f"| `{name}/result.json` | {doc['solver']} | {len(doc['rows'])} | `{_sha256(p)}` |")
    lines += [
        "",
        f"Driver: `scripts/tests/external_crosscheck_bdd.py` sha256 `{_sha256(DRIVER)}`;",
        f"runner: `scripts/tests/bdd_predicate_runner.py` sha256 `{_sha256(RUNNER)}`.",
        "",
        "Hai tệp trên là bản chép NGUYÊN BYTE của đầu ra `scripts/tests/external_crosscheck_bdd.py`: việc che",
        "khoá diễn ra ngay trong driver khi ghi (`redact()` trên đuôi stdout/stderr), không có bước hậu kỳ nào,",
        "nên sha256 ở trên cũng là sha256 của tệp mà lần chạy đã ghi.",
        "",
        "Tệp vào mà công cụ ngoài đọc (`rows[].input`, dưới `/tmp`) không commit: chúng tái sinh được từ cặp",
        "(cấu hình, seed) bằng chính driver. Bản clone của công cụ ngoài cũng nằm ngoài repo và không bị sửa",
        "tệp nào.",
        "",
    ]
    readme.write_text("\n".join(lines), encoding="utf-8")

    lines_out = log.read_text(encoding="utf-8").splitlines()
    widest = max(len(x) for x in lines_out)
    print(f"đã ghi {log} ({len(lines_out)} dòng, dòng dài nhất {widest} cột) và {json_dir}/")
    if widest > 118:
        print("CẢNH BÁO: có dòng vượt 118 cột", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
