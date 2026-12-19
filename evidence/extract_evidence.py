#!/usr/bin/env python3
"""Trích xuất bộ bằng chứng đã biên tập (REQ-31) từ `runs/` sang `evidence/`.

`runs/` bị `.gitignore` vì hai lý do: manifest/cycle.json ghi đường dẫn TUYỆT ĐỐI của host, và run
oracle đơn lẻ của Track D (`runs/D-*/`) chứa `candidate.json` với khoá riêng `d` mà solver thu được.
Script này chỉ giữ phần công khai mà manifest của run liệt kê, viết lại đường dẫn thành tương đối so
với thư mục run, tính lại sha256/size và **giữ nguyên `git_commit` mà run ghi lúc chạy** (commit của lần
trích xuất chỉ nằm ở `evidence/index.json`, không được đóng dấu đè lên manifest của run).

Chỉ dùng stdlib (jsonschema được dùng nếu có, để kiểm tra manifest theo schema). Chạy từ gốc repo:

    # trong container ecclab/lab (container chỉ mount worktree nên git không giải được .git → truyền GIT_COMMIT)
    GIT_COMMIT=$(git rev-parse HEAD) python evidence/extract_evidence.py
    # trên host có git
    python evidence/extract_evidence.py

Quy tắc (xem `evidence/README.md`):
1. Chọn vòng lặp (cycle) MỚI NHẤT theo tên của mỗi track D/E/F/G + đúng hai run phía của nó.
2. Chỉ sao chép file JSON mà manifest của run đó liệt kê (`ALLOWED_ARTIFACTS`) + chính `manifest.json`;
   không sao chép thư mục con, không sao chép `runs/D-*/`, không sao chép `truth/`.
3. Viết lại đường dẫn: `artifacts[].relative_path` → tương đối so với thư mục run; `cycle.json`
   `before.manifest` / `after.manifest` → tương đối so với thư mục cycle, trỏ tới bản sao trong `evidence/`;
   **mọi** đường dẫn tuyệt đối còn lại trỏ vào repo (ví dụ `run_dir` trong `comparison.json`) → tương đối so
   với gốc repo, ghi **đường dẫn trường** vào `rewritten` (không ghi giá trị cũ). File không có gì để sửa
   được sao chép **nguyên byte**.
4. Quét bản sao: không chuỗi nào là đường dẫn tuyệt đối, không khoá bí mật (`private_key`, `d`, `k`, …).
5. Ghi `evidence/index.json`: nguồn, sha256 gốc, sha256 bản sao, thời điểm trích xuất, `git_commit` (commit
   **trích xuất**) và `source_runs_git_commit` (commit mà **runner** ghi lúc chạy). Bản sao manifest giữ nguyên
   `git_commit` của run nguồn; chỉ khi run nguồn không ghi commit thì mới gắn commit trích xuất và khai báo
   `git_commit` trong `rewritten`.
6. Artifact **độc lập** (không có run manifest, nên không có `artifacts[]` để dựa vào) chỉ được sao chép khi
   tên file nằm trong danh sách cho phép riêng (`sweep_n.json`, `sweep_q.json`, `lattice_profile.json`, lưới E05
   `sweep.json` lọc theo hình dạng, và bộ bằng chứng Track F `TRACK_F_EVIDENCE_FILES`); đường dẫn tuyệt đối trỏ
   vào repo được viết lại thành tương đối và ghi vào `rewritten`. File không có gì để viết lại được sao chép
   **nguyên byte**. Ngoại lệ duy nhất của "sao chép" là `p256_crt.json` (Track D, nhánh P-256): file nguồn giữ
   `d mod M` mà kẻ tấn công thu được nên **không** được sao chép — script chỉ ghi một bản tóm tắt đã biên tập
   (`p256_crt_summary.json`) lấy theo danh sách trường cho phép, không giữ residue nào.
7. `evidence/run-index.json`: phép chiếu **đã commit** của `runs/**/manifest.json` (chỉ trường được phép, giữ cả
   run failed/timed_out). Đây là thứ `lab.reporting.thesis` / `portfolio` đọc — `runs/` bị `.gitignore` nên báo
   cáo không thể đọc nó và vẫn tái lập được từ một bản clone sạch.
8. `evidence/cve/<cve>/*.stdout.json` **không** do script này sinh hay dọn: chúng là stdout thô của chính bản
   dựng thật (`lab.cve.reproductions.*.attempt(raw_log_dir=…)`), script chỉ **lập chỉ mục** chúng. Chạy lại
   reproduction trước, rồi mới chạy script này.

Script dừng (SystemExit) ngay khi một quy tắc bị vi phạm — không bao giờ "sửa cho qua".
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

EVIDENCE = Path(__file__).resolve().parent
ROOT = EVIDENCE.parent
RUNS = ROOT / "runs"
MANAGED = ("cycles", "track-d", "track-e", "track-f", "track-g")
TRACKS = "DEFG"

# Chỉ những artifact này được sao chép (mọi file khác → dừng, không tự ý thêm).
ALLOWED_ARTIFACTS = {"cycle.json", "sweep.json", "sweep_n.json", "analysis.json", "collection.json",
                     "comparison.json", "before_after.json"}

# Bằng chứng Track F (holdout + đối chứng P-256) của một run KHÔNG có manifest: chỉ những tên này được sao chép.
TRACK_F_EVIDENCE_FILES = ("analysis.json", "analysis_ct.json", "collection.json", "collection_ct.json",
                          "fixed_retest.json", "holdout.json", "p256_control.json", "probe.json")

# Tiền tố đường dẫn tuyệt đối trỏ vào repo (container `ecclab/lab` mount ở `/w`, host là đường dẫn thật).
REPO_PREFIXES = (str(ROOT), "/w")

# Khoá bí mật: luôn bị từ chối.
SECRET_KEYS = {"private_key", "private_scalar", "secret", "secret_key", "seed_secret", "truth",
               "nonces", "nonce_values", "d_values", "k_values"}
# Khoá một giá trị vô hướng: `d`/`k` (khoá riêng / nonce). `nonce` chỉ bị từ chối khi là số hay danh sách
# (trong sweep.json `signer.nonce` là TÊN chính sách "msb_zero"/"deterministic", không phải nonce).
SCALAR_SECRET_KEYS = {"d", "k"}

try:  # kiểm tra manifest theo schema khi môi trường có jsonschema (container ecclab/lab)
    sys.path.insert(0, str(ROOT))
    from lab.common.schemas import validate
except Exception as exc:  # noqa: BLE001 - thiếu jsonschema thì bỏ qua bước validate, có cảnh báo
    validate = None
    VALIDATE_SKIP_REASON = f"{type(exc).__name__}: {exc}"

# Bắt buộc (không bắt lỗi): báo cáo đọc `evidence/run-index.json`, nên thiếu module này thì script phải dừng.
sys.path.insert(0, str(ROOT))
from lab.common.environment import git_commit  # noqa: E402
from lab.common.hashing import sha256_file  # noqa: E402
from lab.reporting.portfolio import write_run_index  # noqa: E402


def rel_under_runs(path: Path) -> Path:
    """Phần đường dẫn sau `runs/` (đường dẫn tuyệt đối của host hoặc của container đều map được)."""
    parts = path.parts
    if "runs" not in parts:
        raise SystemExit(f"đường dẫn không nằm dưới runs/: {path}")
    i = len(parts) - 1 - parts[::-1].index("runs")
    return Path(*parts[i + 1:])


def scan(obj: object, where: str = "") -> list[str]:
    """Danh sách vi phạm: đường dẫn tuyệt đối hoặc khoá bí mật."""
    bad: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = str(k).lower()
            if key in SECRET_KEYS:
                bad.append(f"{where}/{k}: khoá bí mật")
            elif key in SCALAR_SECRET_KEYS and v is not None and not isinstance(v, bool):
                bad.append(f"{where}/{k}: giá trị vô hướng của khoá riêng/nonce")
            elif key == "nonce" and (isinstance(v, (int, list)) and not isinstance(v, bool)):
                bad.append(f"{where}/{k}: giá trị nonce")
            bad += scan(v, f"{where}/{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            bad += scan(v, f"{where}/{i}")
    elif isinstance(obj, str) and obj.startswith("/") and obj.count("/") >= 2:
        bad.append(f"{where}: đường dẫn tuyệt đối {obj!r}")
    return bad


def dump(data: object, path: Path) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n")  # cùng kiểu ghi với writer của lab


def entry(dst: Path, src: Path, rewritten: list[str], kind: str, **extra) -> dict:
    return {"path": str(dst.relative_to(EVIDENCE)), "kind": kind,
            "source": str(src.relative_to(ROOT)) if src.is_relative_to(ROOT) else str(src),
            "source_sha256": sha256_file(src), "source_size": src.stat().st_size,
            "sha256": sha256_file(dst), "size": dst.stat().st_size,
            "rewritten": rewritten, **extra}


def rewrite_payload(src: Path, dst: Path, dst_dir: Path) -> list[str]:
    """Sao chép payload và viết lại đường dẫn tuyệt đối trỏ vào repo.

    `cycle.json` được viết lại `before.manifest` / `after.manifest` thành đường dẫn tương đối trỏ tới bản
    sao trong `evidence/`; **mọi** payload (kể cả artifact của run) còn được quét để viết lại đường dẫn
    tuyệt đối trỏ vào repo thành tương đối so với gốc repo (ví dụ `run_dir` trong `comparison.json` của
    Track D), ghi **đường dẫn trường** vào `rewritten`. File không có gì để sửa được sao chép **nguyên byte**.
    """
    data = json.loads(src.read_text())
    edited: list[str] = []
    if src.name == "cycle.json":
        for side in ("before", "after"):
            side_data = data.get(side)
            if not isinstance(side_data, dict) or not isinstance(side_data.get("manifest"), str):
                raise SystemExit(f"{src}: cycle.json thiếu {side}.manifest")
            rel = rel_under_runs(Path(side_data["manifest"]))
            if not (RUNS / rel).is_file():
                raise SystemExit(f"{src}: {side}.manifest trỏ tới file không tồn tại: {RUNS / rel}")
            side_data["manifest"] = os.path.relpath(EVIDENCE / rel, dst_dir)
            edited.append(f"{side}.manifest")
    fixed = relativize_paths(data, edited)
    if edited:
        dump(fixed, dst)
    else:
        shutil.copyfile(src, dst)
    bad = scan(json.loads(dst.read_text()), dst.name)
    if bad:
        raise SystemExit(f"{dst}: bản sao vi phạm quy tắc: {bad}")
    return edited


def relativize_paths(obj: object, edited: list[str], where: str = "") -> object:
    """Viết lại đường dẫn tuyệt đối trỏ vào repo thành tương đối; chuỗi khác giữ nguyên.

    `edited` chỉ ghi **đường dẫn trường** đã sửa (ví dụ `timer/calibrated_by`), không ghi giá trị cũ — để
    `evidence/index.json` không tự chứa đường dẫn tuyệt đối của máy đo.
    """
    if isinstance(obj, dict):
        return {k: relativize_paths(v, edited, f"{where}/{k}") for k, v in obj.items()}
    if isinstance(obj, list):
        return [relativize_paths(v, edited, f"{where}/{i}") for i, v in enumerate(obj)]
    if isinstance(obj, str) and obj.startswith("/") and obj.count("/") >= 2:
        for prefix in REPO_PREFIXES:
            if obj.startswith(prefix + "/"):
                edited.append(where or "/")
                return obj[len(prefix) + 1:]
    return obj


def rewrite_standalone(src: Path, dst: Path) -> list[str]:
    """Sao chép artifact độc lập (không có manifest): viết lại đường dẫn trong repo, giữ nguyên byte nếu không
    có gì để sửa, rồi quét bản sao như mọi artifact khác."""
    edited: list[str] = []
    fixed = relativize_paths(json.loads(src.read_text()), edited)
    if edited:
        dump(fixed, dst)
    else:
        shutil.copyfile(src, dst)
    bad = scan(json.loads(dst.read_text()), dst.name)
    if bad:
        raise SystemExit(f"{dst}: bản sao vi phạm quy tắc: {bad}")
    return edited


def extract_lattice_profile(commit: str) -> list[dict]:
    """Hồ sơ lattice Track E mới nhất (`lattice_profile.json`; không có run manifest vì nó không phải run theo profile)."""
    files = sorted(RUNS.glob("track-e/*/lattice_profile.json"))
    files = [p for p in files if json.loads(p.read_text()).get("rows")]
    if not files:
        return []
    src = files[-1]
    dst_dir = EVIDENCE / src.parent.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    edited = rewrite_standalone(src, dst)
    return [entry(dst, src, edited, "lattice-profile", manifest=None,
                  note="hồ sơ lattice Track E (số chiều / thời gian / δ), sinh bởi "
                       "lab.track_e.experiments.lattice_profile")]


def extract_track_f_evidence(commit: str) -> list[dict]:
    """Bằng chứng Track F (holdout FP/FN + đối chứng P-256) của run mới nhất KHÔNG có manifest."""
    roots = [d for d in sorted((RUNS / "track-f").glob("*"))
             if d.is_dir() and not (d / "manifest.json").exists() and (d / "holdout.json").is_file()]
    if not roots:
        return []
    src_dir = roots[-1]
    dst_dir = EVIDENCE / src_dir.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    for name in TRACK_F_EVIDENCE_FILES:
        src = src_dir / name
        if not src.is_file():
            continue
        dst = dst_dir / name
        edited = rewrite_standalone(src, dst)
        entries.append(entry(dst, src, edited, "track-f-evidence", manifest=None,
                             note="bằng chứng Track F (holdout FP/FN + đối chứng P-256) của run không có manifest"))
    return entries


def extract_run(src_dir: Path, commit: str) -> list[dict]:
    """Sao chép một run (manifest + artifact nó liệt kê) vào `evidence/<đường dẫn dưới runs/>`."""
    src_manifest = src_dir / "manifest.json"
    manifest = json.loads(src_manifest.read_text())
    dst_dir = EVIDENCE / src_dir.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    entries: list[dict] = []
    artifacts = []
    for art in manifest.get("artifacts", []):
        rel = Path(art["relative_path"])
        if rel.is_absolute() or ".." in rel.parts:
            raise SystemExit(f"{src_manifest}: artifact không tương đối: {rel}")
        src_file = ROOT / rel
        if src_file.parent.resolve() != src_dir.resolve() or src_file.name not in ALLOWED_ARTIFACTS:
            raise SystemExit(f"{src_manifest}: artifact ngoài danh sách cho phép: {rel}")
        if not src_file.is_file():
            raise SystemExit(f"{src_manifest}: thiếu artifact {src_file}")
        dst_file = dst_dir / src_file.name
        edited = rewrite_payload(src_file, dst_file, dst_dir)
        artifacts.append({"artifact_id": art["artifact_id"], "relative_path": src_file.name,
                          "sha256": sha256_file(dst_file), "size": dst_file.stat().st_size,
                          "media_type": art["media_type"]})
        entries.append(entry(dst_file, src_file, edited, "artifact"))
    manifest["artifacts"] = artifacts
    rewritten = ["artifacts[].relative_path", "artifacts[].sha256", "artifacts[].size"]
    if not str(manifest.get("git_commit") or "").strip():
        # Run nguồn không ghi commit (không có env, không giải được git): gắn commit trích xuất và KHAI BÁO
        # trong `rewritten` — không bao giờ đóng dấu đè lên commit thật của run.
        manifest["git_commit"] = commit
        rewritten.append("git_commit")
    bad = scan(manifest, "manifest.json")
    if bad:
        raise SystemExit(f"{src_manifest}: manifest vi phạm quy tắc: {bad}")
    if validate is not None:
        errors = validate("run-manifest", manifest)
        if errors:
            raise SystemExit(f"{src_manifest}: manifest không qua schema: {errors}")
    dst_manifest = dst_dir / "manifest.json"
    dump(manifest, dst_manifest)
    entries.append(entry(dst_manifest, src_manifest, rewritten, "run-manifest",
                         run_id=manifest["run_id"], track=manifest["track"], profile=manifest["profile"],
                         outcome=manifest["outcome"], created_at=manifest["created_at"]))
    return entries


def newest_cycles() -> dict[str, Path]:
    out: dict[str, Path] = {}
    for track in TRACKS:
        files = sorted((RUNS / "cycles").glob(f"{track}-*/cycle.json"))
        if not files:
            raise SystemExit(f"không có cycle nào cho track {track} trong {RUNS / 'cycles'}")
        out[track] = files[-1].parent  # tên thư mục là dấu thời gian UTC → phần tử cuối là mới nhất
    return out


def extract_sweep_n(commit: str) -> list[dict]:
    """Sweep N P-521 mới nhất (`sweep_n.json`, không có run manifest: nó không phải run theo profile)."""
    files = sorted(RUNS.glob("track-e/*/sweep_n.json"))
    files = [p for p in files if json.loads(p.read_text()).get("rows")]
    if not files:
        return []
    src = files[-1]
    dst_dir = EVIDENCE / src.parent.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    edited = rewrite_standalone(src, dst)
    bad = scan(json.loads(dst.read_text()), dst.name)
    if bad:
        raise SystemExit(f"{dst}: bản sao vi phạm quy tắc: {bad}")
    return [entry(dst, src, edited, "sweep", manifest=None,
                  note="sweep tham số N (không đọc deploy/profiles/*.yaml nên không có run manifest)")]


def source_runs_commit(entries: list[dict]) -> tuple[str | None, str]:
    """Commit mà runner Track D ghi lúc chạy (`runs/D-*/environment.json` — file này KHÔNG được sao chép)."""
    for e in entries:
        if e["kind"] != "artifact" or not e["path"].endswith("comparison.json"):
            continue
        for side in json.loads((EVIDENCE / e["path"]).read_text()).values():
            run_id = side.get("run_id") if isinstance(side, dict) else None
            env = RUNS / str(run_id) / "environment.json" if run_id else None
            if env is not None and env.is_file():
                commit = json.loads(env.read_text()).get("git_commit")
                if commit:
                    return commit, f"environment.json của runs/{run_id} (runner Track D ghi git_commit lúc chạy)"
    return None, "không tìm thấy environment.json của run nguồn"


def _newest_standalone(pattern: str, accept) -> Path | None:
    """Newest file under `runs/` matching `pattern` whose parsed JSON passes `accept` (unreadable ones skipped)."""
    for path in sorted(RUNS.glob(pattern), reverse=True):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if accept(data):
            return path
    return None


def extract_sweep_q() -> list[dict]:
    """Sweep Q của Track D mới nhất (`sweep_q.json`): tỉ lệ thành công theo ngân sách truy vấn oracle."""
    src = _newest_standalone("track-d/*/sweep_q.json", lambda d: isinstance(d, dict) and bool(d.get("rows")))
    if src is None:
        return []
    dst_dir = EVIDENCE / src.parent.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    return [entry(dst, src, rewrite_standalone(src, dst), "sweep", manifest=None,
                  note="sweep tham số Q (ngân sách truy vấn oracle) của Track D; không đọc deploy/profiles/*.yaml "
                       "nên không có run manifest")]


def extract_e05_sweep() -> list[dict]:
    """Lưới E05 mới nhất (`sweep.json` có `config` + `success_rate` trong mọi row).

    Cùng tên file với `sweep.json` của vòng lặp (một row mỗi seed, không có `config`) nên phải lọc theo
    hình dạng — xem `lab.reporting.charts.is_e05_sweep`.
    """
    def is_grid(d) -> bool:
        rows = d.get("rows") if isinstance(d, dict) else None
        return (isinstance(rows, list) and bool(rows)
                and all(isinstance(r, dict) and isinstance(r.get("config"), dict) and "success_rate" in r
                        for r in rows))

    src = _newest_standalone("track-e/*/sweep.json", is_grid)
    if src is None:
        return []
    dst_dir = EVIDENCE / src.parent.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    return [entry(dst, src, rewrite_standalone(src, dst), "sweep", manifest=None,
                  note="lưới E05 (model × curve × số chữ ký) của Track E; không đọc deploy/profiles/*.yaml "
                       "nên không có run manifest")]


def index_cve_raw_logs() -> list[dict]:
    """Index the raw stdout of the CVE reproductions (`evidence/cve/<cve>/*.stdout.json`).

    These files are written by the reproduction itself (`lab.cve.reproductions.*.attempt(raw_log_dir=…)`),
    not copied out of `runs/`, so there is no source run to hash — the file IS its own source. They are
    what makes a `real_build` dossier verifiable: `evidence.relative_path` points here, never at the
    dossier itself.
    """
    out: list[dict] = []
    for path in sorted((EVIDENCE / "cve").rglob("*.stdout.json")):
        out.append(entry(path, path, [], "cve-raw-log", manifest=None,
                         note="stdout thô của bản dựng thật (CVE reproduction), không phải bản sao từ runs/"))
    return out


# Trường của một receiver trong `p256_crt.json` được phép sang bản công khai (danh sách CHO PHÉP, không phải
# danh sách cấm: một trường mới trong artifact nguồn không thể tự lọt sang `evidence/`).
P256_CRT_RECEIVER_FIELDS = (
    "receiver", "profile", "point_validation", "x_only", "run_id", "run_dir", "status", "outcome",
    "oracle_queries", "residues_recovered", "ambiguous", "rejected", "modulus_covered",
    "modulus_covered_bits", "key_bits", "key_bits_covered", "key_bits_remaining", "candidates_in_range",
    "d", "breaks", "not",
)
P256_CRT_SCOPE_FIELDS = ("full_key_recovered", "d", "modulus_covered_bits", "key_bits", "key_bits_remaining",
                         "statement")


def p256_crt_summary(data: dict) -> dict:
    """Biên tập `p256_crt.json` (Track D, nhánh P-256) thành bản tóm tắt công khai: số đếm, không residue.

    Artifact nguồn giữ `receivers[].d_mod_modulus` — chính là `d mod M` mà kẻ tấn công thu được — nên nó
    không bao giờ được sao chép vào `evidence/`. Bản tóm tắt này chỉ giữ số đếm, modulus phủ và phạm vi
    trung thực, đủ để tái dựng bảng ở báo cáo §4.1.4 từ một bản clone sạch.
    """
    receivers = {}
    for name, r in data["receivers"].items():
        missing = [f for f in P256_CRT_RECEIVER_FIELDS if f not in r]
        if missing:
            raise SystemExit(f"p256_crt.json: receiver {name} thiếu trường {missing}")
        receivers[name] = {f: r[f] for f in P256_CRT_RECEIVER_FIELDS}
    scope = data["honest_scope"]
    missing = [f for f in P256_CRT_SCOPE_FIELDS if f not in scope]
    if missing:
        raise SystemExit(f"p256_crt.json: honest_scope thiếu trường {missing}")
    return {
        "track": data["track"],
        "branch": data["branch"],
        "curve": {"name": data["curve"]["name"], "n_bits": data["curve"]["n_bits"]},
        "receiver_model": data["receiver_model"],
        "attack_orders": [int(p["order"]) for p in data["attack_points"]],
        "receivers": receivers,
        "honest_scope": {f: scope[f] for f in P256_CRT_SCOPE_FIELDS},
        "redaction": ("Bản tóm tắt đã biên tập của runs/track-d/<stamp>/p256_crt.json: chỉ giữ số đếm và "
                      "modulus phủ; `d_mod_modulus` (residue kẻ tấn công thu được) KHÔNG có trong file này."),
    }


def extract_p256_crt_summary() -> list[dict]:
    """Bản tóm tắt đã biên tập của lần chạy CRT P-256 mới nhất (`runs/track-d/*/p256_crt.json`)."""
    def is_crt(d) -> bool:
        return (isinstance(d, dict) and isinstance(d.get("receivers"), dict)
                and {"vulnerable_full_point", "vulnerable_x_only", "fixed"} <= set(d["receivers"])
                and isinstance(d.get("attack_points"), list) and isinstance(d.get("honest_scope"), dict))

    src = _newest_standalone("track-d/*/p256_crt.json", is_crt)
    if src is None:
        return []
    dst_dir = EVIDENCE / src.parent.relative_to(RUNS)
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / "p256_crt_summary.json"
    edited: list[str] = []
    dump(relativize_paths(p256_crt_summary(json.loads(src.read_text())), edited), dst)
    bad = scan(json.loads(dst.read_text()), dst.name)
    if bad:
        raise SystemExit(f"{dst}: bản tóm tắt vi phạm quy tắc: {bad}")
    return [entry(dst, src, edited, "p256-crt-summary", manifest=None,
                  note="bản tóm tắt đã biên tập của p256_crt.json (Track D, nhánh P-256): số đếm + modulus phủ, "
                       "không giữ `d mod M`; file nguồn nằm trong runs/ và không được sao chép")]


def main() -> int:
    if not RUNS.is_dir():
        raise SystemExit(f"không có {RUNS}")
    commit, commit_source = git_commit()
    for name in MANAGED:  # chỉ dọn những thư mục script này quản lý
        shutil.rmtree(EVIDENCE / name, ignore_errors=True)
    entries: list[dict] = []
    for track, cycle_dir in newest_cycles().items():
        cycle = json.loads((cycle_dir / "cycle.json").read_text())
        for side in ("before", "after"):  # hai phía trước, để cycle.json trỏ tới bản sao đã có
            src_dir = RUNS / rel_under_runs(Path(cycle[side]["manifest"])).parent
            entries += extract_run(src_dir, commit)
        entries += extract_run(cycle_dir, commit)
        print(f"track {track}: {cycle_dir.name} + 2 run phía")
    sweep = extract_sweep_n(commit)
    entries += sweep
    if sweep:
        print(f"sweep N: {sweep[0]['path']}")
    for label, fn in (("sweep Q", extract_sweep_q), ("sweep E05", extract_e05_sweep)):
        got = fn()
        entries += got
        if got:
            print(f"{label}: {got[0]['path']}")
    raw_logs = index_cve_raw_logs()
    entries += raw_logs
    if raw_logs:
        print(f"raw log CVE: {len(raw_logs)} file")
    p256 = extract_p256_crt_summary()
    entries += p256
    if p256:
        print(f"P-256 CRT summary: {p256[0]['path']}")
    profile = extract_lattice_profile(commit)
    entries += profile
    if profile:
        print(f"lattice profile: {profile[0]['path']}")
    track_f = extract_track_f_evidence(commit)
    entries += track_f
    if track_f:
        print(f"track F evidence: {len(track_f)} file trong {track_f[0]['path'].rsplit('/', 1)[0]}")
    src_commit, src_basis = source_runs_commit(entries)
    index = {
        "schema": "ecc-ra/evidence-index/1",
        "git_commit": commit,
        "git_commit_source": commit_source,
        "extracted_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_root": "runs",
        "selection": "cycle mới nhất theo tên của mỗi track D/E/F/G + hai run phía của nó + sweep N P-521 mới nhất"
                     " + sweep Q Track D mới nhất + lưới E05 Track E mới nhất + hồ sơ lattice Track E mới nhất"
                     " + bằng chứng Track F của run không có manifest mới nhất + stdout thô của các CVE reproduction"
                     " + bản tóm tắt đã biên tập của lần chạy CRT P-256 mới nhất",
        "source_runs_git_commit": src_commit,
        "source_runs_git_commit_basis": src_basis,
        "schema_validated": validate is not None,
        "entries": sorted(entries, key=lambda e: e["path"]),
    }
    if validate is None:
        index["schema_validation_skipped"] = VALIDATE_SKIP_REASON
    dump(index, EVIDENCE / "index.json")
    write_run_index(RUNS, EVIDENCE / "run-index.json", git_commit=commit)
    print(f"git_commit={commit} ({commit_source}); {len(entries)} file; index: evidence/index.json")
    print("run index: evidence/run-index.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
