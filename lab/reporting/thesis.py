"""V05 — thesis (40–60 page report) assembled from real evidence + the author's prose.

The report STRUCTURE with real data tables (CVE status, corpus registry, vulnerable/fixed
comparison, run totals, milestones, work factor, figures) is generated here; the narrative of
each chapter is read from `docs/report/prose/NN-*.md` (one file per chapter, sorted by the
numeric prefix) and appended where the author-prose marker used to sit. Prose may use the
tokens `{{CORPUS_RANGE}}`, `{{REGISTRY_GENERATED_AT}}`, `{{REGISTRY_ARTIFACTS}}`, `{{N_CVE}}`,
`{{N_REPRODUCED}}`, `{{N_PARTIAL}}`, `{{N_LITERATURE}}`, `{{N_BLOCKED}}`, `{{PENDING_TABLE}}`,
`{{TRACK_D_Q_SWEEP}}`, `{{ABLATION_TABLE}}`, `{{P256_CRT_TABLE}}`, `{{LATTICE_PROFILE_TABLE}}`, `{{GUARD_TESTS}}`, `{{EVIDENCE_RULES}}`
and the evidence tokens `{{EVIDENCE_TABLE}}`, `{{EVIDENCE_SUMMARY}}`, `{{EVIDENCE_COUNTS}}`, `{{EVIDENCE_PROVENANCE}}`;
token `{{REPORT_WORDS}}` ở phần đầu báo cáo được giải quyết sau cùng, bằng cách lặp số từ tới điểm bất động. Every one of them is
resolved from the data on disk, and an unresolved `{{` aborts the build. Numbers come only from real artifacts —
nothing is fabricated, and no private key is surfaced.
"""

import ast
import json
import re
from collections import Counter
from pathlib import Path

from lab.reporting.before_after import comparison, render_markdown
from lab.reporting.portfolio import cve_summary, committed_runs, track_summary
from lab.work_factor import track_table

CHAPTERS = [
    "Mở đầu",
    "Cơ sở lý thuyết ECC",
    "Mối đe doạ & thất bại triển khai",
    "Bốn track tấn công (D/E/F/G)",
    "Baseline A/B/C",
    "CVE lịch sử",  # prefixed with the real dossier count in build_thesis
    "Corpus & tái lập",
    "Đánh giá & thống kê",
    "Kết luận",
    "Phụ lục: bằng chứng",
]

_AUTHOR = "> _[Phần văn xuôi: tác giả hoàn thiện]_"

_PROSE_DIR = Path("docs") / "report" / "prose"

# A real marker is `<!-- PENDING:<key> -->` with a lowercase key; the generic prose mentions of the
# convention (`<!-- PENDING:... -->`, `<!-- PENDING:<khóa> -->`) deliberately do not match.
_PENDING_RE = re.compile(r"<!--\s*PENDING:([a-z0-9][a-z0-9-]*)\s*-->")

# What each open item would need, shown in the appendix table. A key that is not listed here is
# still reported (the table never hides a marker), just without a description. Every entry must
# correspond to a marker that is still in the prose — `test_pending_notes_have_no_dead_entries`
# fails when a marker is closed and its note is left behind.
_PENDING_NOTES = {
    "track-f-x86-64-pinned":
        "Phép đo chuẩn ở mức ~300 ns trên host Linux x86_64 có ghim nhân và tắt turbo (mục 4.3.6 và mục 6.4).",
    "cve-2026-26007-sect-witness":
        "Witness off-subgroup thật trên binary pyca/cryptography (SECT) cho CVE-2026-26007 (mục 6.3.3).",
}


def _chapter_of(name: str) -> int | None:
    """`04-bon-track-tan-cong.md` -> 4 (1-based chapter number); None when the prefix is not numeric."""
    head = name.split("-", 1)[0]
    return int(head) if head.isdigit() else None


def _load_prose(root: Path) -> dict[int, str]:
    """Author prose per 1-based chapter number, read from `docs/report/prose/NN-*.md`."""
    d = Path(root) / _PROSE_DIR
    prose: dict[int, str] = {}
    if not d.is_dir():
        return prose
    for p in sorted(d.glob("*.md")):
        idx = _chapter_of(p.name)
        if idx is None or not 1 <= idx <= len(CHAPTERS):
            continue
        prose[idx] = p.read_text(encoding="utf-8").strip("\n")
    return prose


#: The `### N.0` heading a chapter's prose opens with. The number must END there: a body opening with
#: `### 4.0.1` is a sub-section, never the explainer, so the lookahead refuses a `.`/`0` after it. The
#: heading may be followed by its title (a space) or by nothing at all — a bare `### 4.0` line used to
#: fail the match, which returned the whole body and put the head-of-chapter tables back in FRONT of the
#: explainer they belong to.
_HEAD_SECTION = re.compile(r"### \d+\.0(?=[ \t]|\n|$)")


def _split_head(text: str) -> tuple[str, str]:
    """The `### N.0` section a chapter's prose opens with, and everything after it.

    Chapters 4 and 6 open with a section that explains the tables the generator emits at the head of the
    chapter. Emitting that section BEFORE its tables lets the tables carry `N.0.1` / `N.0.2` numbers that
    ascend in document order, instead of following the explainer they belong to. A prose body that does
    not open with such a section (or has no second section to cut at) is returned whole, so a chapter
    that loses its prose still gets its fallback marker in one piece.
    """
    m = _HEAD_SECTION.match(text)
    nxt = re.search(r"^### ", text[m.end():], re.M) if m else None
    if not m or not nxt:
        return "", text
    cut = m.end() + nxt.start()
    return text[:cut].rstrip("\n") + "\n", text[cut:]


def _pending_table(prose: dict[int, str]) -> str:
    """Appendix table of every `<!-- PENDING:<key> -->` marker that is still in the prose.

    Generated from the prose itself, so the appendix can never drift from the body: when a marker is
    replaced by a real measurement, its row disappears on the next build.
    """
    found: dict[str, list[int]] = {}
    for idx, text in sorted(prose.items()):
        for key in _PENDING_RE.findall(text):
            if idx not in found.setdefault(key, []):
                found[key].append(idx)
    if not found:
        return "_(không còn marker `PENDING` nào trong văn xuôi)_"
    lines = ["| marker | chương | nội dung còn thiếu |", "|---|---|---|"]
    for key in sorted(found):
        chs = ", ".join(str(i) for i in found[key])
        note = _PENDING_NOTES.get(key, "_(chưa có mô tả trong generator)_")
        lines.append(f"| `<!-- PENDING:{key} -->` | {chs} | {note} |")
    return "\n".join(lines)


def _cve_table(d7: Path) -> str:
    s = cve_summary(d7)
    rows = "".join(f"| {k} | {v} |\n" for k, v in sorted(s.items()))
    return "| trạng thái | số CVE |\n|---|---|\n" + rows + f"\nTổng: {sum(s.values())} CVE.\n"


_EVIDENCE_INDEX = Path("evidence") / "index.json"
_EVIDENCE_EXTRACTOR = Path("evidence") / "extract_evidence.py"
_EVIDENCE_MISSING = "_(chưa có `evidence/index.json` — chạy `python evidence/extract_evidence.py`)_"
_RULE_RE = re.compile(r"^\d+\. ", re.M)


def _evidence_rules(root: Path) -> str:
    """Số quy tắc mà `evidence/extract_evidence.py` tự liệt kê trong docstring của nó.

    Văn xuôi không gõ tay con số này: thêm hay bớt một quy tắc trong script thì báo cáo đổi theo, và khi
    không đọc được danh sách thì build dừng chứ không in một con số đoán.
    """
    try:
        docstring = (Path(root) / _EVIDENCE_EXTRACTOR).read_text(encoding="utf-8").split('"""', 2)[1]
    except (OSError, IndexError) as exc:
        raise ValueError(f"không đọc được docstring của {_EVIDENCE_EXTRACTOR}: {exc}") from exc
    rules = _RULE_RE.findall(docstring)
    if not rules:
        raise ValueError(f"{_EVIDENCE_EXTRACTOR}: docstring không liệt kê quy tắc nào")
    return str(len(rules))


def _evidence_index(root: Path) -> dict | None:
    """The committed evidence index, or None when it has not been extracted yet."""
    try:
        data = json.loads((Path(root) / _EVIDENCE_INDEX).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return None
    if not all(isinstance(e, dict) for e in data["entries"]):  # phần tử không phải dict: coi như chưa trích xuất
        return None
    return data


def _group_int(n: int) -> str:
    """12345 -> `12 345` (plain-space thousands grouping used in the Vietnamese prose)."""
    return f"{n:,}".replace(",", " ")


def _short_commit(commit: object) -> str:
    """`d756ad16b4a1…` -> `d756ad16…` (the prose quotes the first eight hex digits, never the whole hash)."""
    text = str(commit or "")
    return f"{text[:8]}…" if len(text) > 8 else (text or "_(không ghi)_")


def _evidence_counts(idx: dict | None) -> str:
    if idx is None:
        return _EVIDENCE_MISSING
    kinds = Counter(str(e.get("kind", "?")) for e in idx["entries"])
    detail = ", ".join(f"{n} `{k}`" for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))
    return f"**{len(idx['entries'])} mục** ({detail})"


def _evidence_provenance(idx: dict | None) -> str:
    """Provenance của index cho ô bảng §8.5 — sinh từ `index.json`, không bao giờ gõ tay.

    `git_commit` đổi mỗi lần trích xuất lại; nếu văn xuôi tự gõ thì báo cáo sẽ lệch khỏi index đã commit.
    """
    if idx is None:
        return _EVIDENCE_MISSING
    return (f"`git_commit = {_short_commit(idx.get('git_commit'))}` (lần trích xuất), "
            f"`source_runs_git_commit = {_short_commit(idx.get('source_runs_git_commit'))}` "
            f"(commit mà runner ghi lúc chạy), "
            f"`schema_validated = {str(idx.get('schema_validated')).lower()}`")


def _evidence_summary(root: Path) -> str:
    """One sentence describing the evidence index, generated from the index itself."""
    idx = _evidence_index(root)
    if idx is None:
        return _EVIDENCE_MISSING
    total = sum(int(e.get("size", 0)) for e in idx["entries"])

    text = (f"Index có {_evidence_counts(idx)}, tổng dung lượng **{_group_int(total)} byte**; "
            f"`extracted_at = {idx.get('extracted_at')}`, `git_commit = {_short_commit(idx.get('git_commit'))}` "
            f"(nguồn `{idx.get('git_commit_source')}`), "
            f"`source_runs_git_commit = {_short_commit(idx.get('source_runs_git_commit'))}`, "
            f"`schema_validated = {str(idx.get('schema_validated')).lower()}`. "
            f"Chuỗi `selection` của index ghi: “{idx.get('selection')}”.")
    # An index updated IN PLACE after its extraction says so in the index itself; a full re-extraction drops
    # the key (it no longer applies) and this sentence goes with it, so the report can never claim a full
    # extraction that did not happen.
    extra = idx.get("incremental_reindex")
    if isinstance(extra, dict) and extra.get("at"):
        text += (f" Index được cập nhật **tăng dần** vào `{extra['at']}` cho phạm vi `{extra.get('scope')}` "
                 f"({len(extra.get('entries') or [])} mục mới), KHÔNG trích xuất lại toàn bộ; index tự ghi lý do: "
                 f"“{extra.get('reason')}”.")
    return text


def _evidence_table(root: Path) -> str:
    """Appendix table of every committed evidence file, generated from `evidence/index.json`."""
    idx = _evidence_index(root)
    if idx is None:
        return _EVIDENCE_MISSING
    lines = ["| # | đường dẫn trong `evidence/` | loại | kích thước (byte) | run / hồ sơ / kết quả |",
             "|---:|---|---|---:|---|"]
    for i, e in enumerate(idx["entries"], 1):
        if e.get("kind") == "run-manifest":
            meta = (f"`{e.get('run_id')}` — {e.get('track')} / `{e.get('profile')}` / `{e.get('outcome')}`")
        else:
            meta = "—"
        lines.append(f"| {i} | `{e['path']}` | {e.get('kind', '?')} | {e.get('size', 0)} | {meta} |")
    return "\n".join(lines)


def _registry_table(reg_path: Path) -> str:
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "_(registry chưa sinh)_\n"
    rows = "".join(f"| {e['id']} | {e['label']} | {len(e.get('artifacts', []))} |\n" for e in reg["entries"])
    return "| id | nhãn | artifacts |\n|---|---|---|\n" + rows


def _registry_meta(reg_path: Path) -> tuple[str, int]:
    """(`generated_at`, tổng số artifact) đọc từ registry — văn xuôi không được gõ tay hai giá trị này."""
    try:
        reg = json.loads(reg_path.read_text(encoding="utf-8"))
        return str(reg.get("generated_at") or "_(không ghi)_"), sum(len(e.get("artifacts", [])) for e in reg["entries"])
    except (OSError, ValueError, KeyError, TypeError):
        return "_(registry chưa sinh)_", 0


def _num(x: object) -> str:
    """Vietnamese decimal comma with at least one decimal (`1.0` -> `1,0`, `0.2775` -> `0,2775`)."""
    text = f"{float(x):.4f}".rstrip("0")
    if text.endswith("."):
        text += "0"
    return text.replace(".", ",")


def _fixed(x: object, ndigits: int) -> str:
    """Vietnamese decimal comma at a fixed precision (`0.31` -> `0,3100` at four digits)."""
    return f"{float(x):.{ndigits}f}".replace(".", ",")


def _fixed_or_dash(x: object, ndigits: int) -> str:
    """`_fixed`, or an em dash when the artifact left the value null.

    Every numeric column of the lattice table goes through this, so a null in any of them renders as `—`
    instead of raising `TypeError` out of `build_thesis()` (the eighth review wave found two columns guarded
    and four not).
    """
    return "—" if x is None else _fixed(x, ndigits)


def _cell(x: object) -> str:
    """An integer cell of the lattice table, or an em dash when the artifact left the value null."""
    return "—" if x is None else str(x)


def _lattice_model(row: dict) -> str:
    """`msb_zero`, or `window` (4+4) when the artifact's own `leak_params` split the window."""
    params = row.get("leak_params") or {}
    model = f"`{row['model']}`"
    if isinstance(params, dict) and "high_bits" in params and "low_bits" in params:
        model += f" ({params['high_bits']}+{params['low_bits']})"
    return model


def _lattice_verdict(recovered: object) -> str:
    """The "Kết quả" column: `—` when the artifact left it null, "thu hồi" only for the boolean `True`.

    The type is checked here and not only in the row filter: the string `"false"` is truthy, so `if recovered:`
    printed "thu hồi" for a case that did not recover — the ninth review wave measured exactly that.
    """
    if recovered is None:
        return "—"
    if recovered is True:
        return "thu hồi"
    if recovered is False:
        return "**không** thu hồi"
    raise TypeError(f"recovered phải là bool hoặc null, nhận {recovered!r}")


def _lattice_profile_table(root: Path) -> str:
    """Bảng hồ sơ lattice của Track E (§4.2), sinh từ artifact đã biên tập trong `evidence/`.

    Chỉ đọc `evidence/`: `runs/` bị `.gitignore`, nên bảng phải dựng lại được từ một bản clone sạch — và cột mô
    hình rò rỉ lấy `leak_params` của chính artifact thay vì chú thích gõ tay. Artifact thiếu khoá, hoặc có giá
    trị không phải số ở cột số, thì bị bỏ qua và bảng rơi về thông báo “chưa có …”; giá trị `null` hợp lệ thì
    hiện `—` (`_fixed_or_dash` / `_cell` / `_lattice_verdict`). Cột số không nhận `bool` (trong Python `True` là
    một `int`), và `recovered` chỉ nhận `bool` hoặc `null`.
    """
    root = Path(root)
    required = {"curve", "model", "leak_params", "n_signatures", "leaked_bits", "lattice_dim", "seconds",
                "lll_delta", "root_hermite_factor", "key_row_log2_norm", "key_row_root_hermite", "recovered"}
    numeric = ("n_signatures", "leaked_bits", "lattice_dim", "seconds", "lll_delta", "root_hermite_factor",
               "key_row_log2_norm", "key_row_root_hermite")

    def _row_ok(r: object) -> bool:
        return (isinstance(r, dict) and required <= set(r)
                and all(r[k] is None or (isinstance(r[k], (int, float)) and not isinstance(r[k], bool))
                        for k in numeric)
                and (r["recovered"] is None or isinstance(r["recovered"], bool)))

    for path in sorted(root.glob("evidence/track-e/*/lattice_profile.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows = data.get("rows") if isinstance(data, dict) else None
        if not (isinstance(rows, list) and rows and all(_row_ok(r) for r in rows)):
            continue
        table = ["| Đường cong | Mô hình rò rỉ | `m` | Bit rò | Chiều | Thời gian (s) | `δ` (LLL) | "
                 "`δ` đo (vector ngắn nhất) | `‖hàng khoá‖` (bit) | `δ` hàng khoá | Kết quả |",
                 "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
        for r in rows:
            norm = _fixed_or_dash(r["key_row_log2_norm"], 1)
            hermite = _fixed_or_dash(r["key_row_root_hermite"], 4)
            verdict = _lattice_verdict(r["recovered"])
            table.append(f"| {r['curve']} | {_lattice_model(r)} | {_cell(r['n_signatures'])} | "
                         f"{_cell(r['leaked_bits'])} | {_cell(r['lattice_dim'])} | "
                         f"{_fixed_or_dash(r['seconds'], 4)} | "
                         f"{_fixed_or_dash(r['lll_delta'], 2)} | "
                         f"{_fixed_or_dash(r['root_hermite_factor'], 4)} | {norm} | {hermite} | {verdict} |")
        return "\n".join(table)
    return ("_(chưa có `evidence/track-e/*/lattice_profile.json` — chạy "
            "`python -m lab.track_e.experiments.lattice_profile` rồi `python evidence/extract_evidence.py`)_")


def _q_transition_note(rows: list[dict]) -> str:
    """Derived sentence about where the success rate flips, or "" when the sweep does not show one.

    The sweep is 0/N up to some Q and N/N from some Q on; the sentence states both Wilson intervals
    and whether they overlap, so the conclusion follows from the artifact instead of from prose.
    """
    zero = [r for r in rows if r.get("trials") and r.get("recovered") == 0]
    full = [r for r in rows if r.get("trials") and r.get("recovered") == r.get("trials")]
    if not zero or not full:
        return ""
    lo, hi = max(zero, key=lambda r: r["Q"]), min(full, key=lambda r: r["Q"])
    if lo["Q"] >= hi["Q"]:
        return ""
    overlap = lo["ci_low"] <= hi["ci_high"] and hi["ci_low"] <= lo["ci_high"]
    verdict = ("hai khoảng **chồng nhau**, nên bảng chưa kết luận được khoảng chuyển tiếp"
               if overlap else
               "hai khoảng **không** chồng nhau, nên kết luận được khoảng chuyển tiếp nằm giữa hai giá trị Q đó "
               "— nhưng bảng không xác định được một ngưỡng chính xác hơn bên trong khoảng")
    return (f"\n\nÔ 0/{lo['trials']} cao nhất là Q = {lo['Q']} (CI Wilson 95% "
            f"[{_num(lo['ci_low'])}; {_num(lo['ci_high'])}]) và ô {hi['recovered']}/{hi['trials']} thấp nhất là "
            f"Q = {hi['Q']} (CI [{_num(hi['ci_low'])}; {_num(hi['ci_high'])}]): {verdict}.")


def _track_d_q_sweep(root: Path) -> str:
    """Track D success-vs-query-budget table, read from the COMMITTED sweep artifact.

    Only `evidence/` is read: `runs/` is gitignored and may hold a newer sweep, and the report has to
    be byte-identical when it is rebuilt from a clean clone.
    """
    root = Path(root)
    for path in sorted(root.glob("evidence/track-d/*/sweep_q.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rows = data.get("rows") if isinstance(data, dict) else None
        if not (isinstance(rows, list) and rows
                and all(isinstance(r, dict) and {"Q", "trials", "recovered", "rate", "ci_low", "ci_high"} <= set(r)
                        for r in rows)):
            continue
        rows = sorted(rows, key=lambda r: r["Q"])
        seeds = data.get("seeds") or []
        if not (isinstance(seeds, list)
                and all(isinstance(s, (int, str)) and not isinstance(s, bool) for s in seeds)):
            continue  # seeds phải là list các scalar: seeds[0]..seeds[-1] được in thành một khoảng
        head = (f"Nguồn: `{path.relative_to(root)}` — {len(seeds)} seed công khai"
                + (f" (`{seeds[0]}..{seeds[-1]}`)" if seeds else "") + ".\n\n")
        table = ["| Q (ngân sách truy vấn) | trials | recovered | tỉ lệ | CI 95% (Wilson) |",
                 "|---:|---:|---:|---:|---|"]
        table += [f"| {r['Q']} | {r['trials']} | {r['recovered']} | {_num(r['rate'])} | "
                  f"[{_num(r['ci_low'])}; {_num(r['ci_high'])}] |" for r in rows]
        return head + "\n".join(table) + _q_transition_note(rows)
    return ("_(chưa có `evidence/track-d/*/sweep_q.json` — chạy "
            "`python -m lab.track_d.experiments.run_d --sweep-q --seeds 10` rồi `python evidence/extract_evidence.py`)_")


_GUARD_TEST_FILES = ("lab/tests/test_thesis.py", "lab/tests/test_no_dangling_refs.py")


def _guard_tests(root: Path) -> str:
    """Số test canh báo cáo, đếm từ cây cú pháp của hai tệp test trên đĩa.

    Văn xuôi không gõ tay con số này: thêm hay bớt một test trong hai tệp canh thì báo cáo đổi theo, nên
    phụ lục không thể lệch khỏi tệp test như nó đã từng lệch. Tệp được PARSE chứ không quét bằng regex
    (`^def test_` chỉ thấy một test ở cột 0): một test chuyển vào trong class hay đổi thành `async def` vẫn
    được đếm, và một dòng `def test_…` nằm trong docstring thì không (14B-179).
    """
    counts = []
    for rel in _GUARD_TEST_FILES:
        try:
            tree = ast.parse((Path(root) / rel).read_text(encoding="utf-8"), filename=rel)
        except (OSError, SyntaxError) as exc:
            raise ValueError(f"không đọc/parse được {rel}: {exc}") from exc
        counts.append(sum(1 for node in ast.walk(tree)
                          if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                          and node.name.startswith("test_")))
    return f"{sum(counts)} test ({counts[0]} trong `test_thesis.py` và {counts[1]} trong `test_no_dangling_refs.py`)"


_P256_RECEIVER_ORDER = ("vulnerable_full_point", "vulnerable_x_only", "fixed")
_P256_RECEIVER_LABELS = {
    "vulnerable_full_point": "so sánh cả điểm",
    "vulnerable_x_only": "đúng hình dạng backend",
    "fixed": "bản vá SEC-C01",
}


#: Every key the P-256 table reads out of a receiver, and the ones that must be numbers.
_P256_REQUIRED = {"oracle_queries", "key_bits", "residues_recovered", "ambiguous", "rejected",
                  "modulus_covered", "modulus_covered_bits", "d"}
_P256_NUMERIC = ("oracle_queries", "key_bits", "residues_recovered", "modulus_covered_bits")


def _p256_receiver_ok(r: object) -> bool:
    """A receiver row the §4.1.4 table may print.

    Tighter than the contract of `_lattice_profile_table`, on purpose: every key present, every numeric column
    a real number (`bool` is an `int` in Python and does not count) with **no** `null` — this table has no
    column that prints `—`, so a `null` would drop the whole table instead of one cell — the two residue lists
    actual lists, `modulus_covered` a string, and `d` still `null`: the summary in `evidence/` drops `d mod M`
    on purpose, so one that carries it is not the redacted artifact this table is allowed to read and the
    whole table falls back to the "chưa có …" notice instead of printing a residue into the report.
    """
    return (isinstance(r, dict) and _P256_REQUIRED <= set(r)
            and all(isinstance(r[k], (int, float)) and not isinstance(r[k], bool) for k in _P256_NUMERIC)
            and isinstance(r["ambiguous"], list) and isinstance(r["rejected"], list)
            and isinstance(r["modulus_covered"], str)
            and r["d"] is None)


def _p256_crt_table(root: Path) -> str:
    """Bảng §4.1.4 (CRT trên receiver P-256 thật), sinh từ bản tóm tắt đã biên tập trong `evidence/`.

    Chỉ đọc `evidence/`: `runs/` bị `.gitignore` và giữ `d mod M`, nên bảng phải dựng lại được từ một bản
    clone sạch. Bản tóm tắt thiếu khoá, sai kiểu ở cột số, hoặc còn giữ `d`, thì bị bỏ qua và bảng rơi về
    thông báo “chưa có …” (`_p256_receiver_ok`) thay vì ném `KeyError` ra khỏi `build_thesis()`.
    """
    root = Path(root)
    for path in sorted(root.glob("evidence/track-d/*/p256_crt_summary.json"), reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        receivers = data.get("receivers")
        orders = data.get("attack_orders")
        if not (isinstance(receivers, dict) and isinstance(orders, list) and orders):
            continue
        if not all(_p256_receiver_ok(receivers.get(name)) for name in _P256_RECEIVER_ORDER):
            continue
        rows = [receivers[name] for name in _P256_RECEIVER_ORDER]
        n = len(orders)
        key_bits = {int(r["key_bits"]) for r in rows}
        if len(key_bits) != 1:  # tiêu đề bảng chỉ in một giá trị, nên các receiver phải cùng độ dài khoá
            raise ValueError(f"{path.relative_to(root)}: key_bits khác nhau giữa các receiver ({sorted(key_bits)})")
        queries = sorted({int(r["oracle_queries"]) for r in rows})
        q_text = (f"{queries[0]} truy vấn oracle cho mỗi receiver" if len(queries) == 1
                  else "truy vấn oracle mỗi receiver: " + ", ".join(str(q) for q in queries))
        head = f"Nguồn: `{path.relative_to(root)}` — {n} bậc nguyên tố, {q_text}.\n\n"
        table = [f"| Receiver | Residue ghim | Mơ hồ | Bị từ chối | Modulus phủ | Bit phủ / {rows[0]['key_bits']} "
                 f"| `d` (đã biên tập, luôn `null`) |",
                 "|---|---:|---:|---:|---|---:|---|"]
        for name in _P256_RECEIVER_ORDER:
            r = receivers[name]
            table.append(f"| `{name}` ({_P256_RECEIVER_LABELS[name]}) | {r['residues_recovered']}/{n} | "
                         f"{len(r['ambiguous'])} | {len(r['rejected'])} | `{r['modulus_covered']}` | "
                         f"{_num(r['modulus_covered_bits'])} | `null` |")
        return head + "\n".join(table)
    return ("_(chưa có `evidence/track-d/*/p256_crt_summary.json` — chạy `python evidence/extract_evidence.py`)_")


def _work_factor_table() -> str:
    rows = "".join(
        f"| {r['track']} | {r['scenario']} | {r['W_eff_bits']} | {r['limiting_component']} | {r['note']} "
        f"| {r['measured']} |\n"
        for r in track_table()
    )
    return ("| track | kịch bản | W_eff (bits) | thành phần giới hạn | ghi chú | đo thật trong lab |\n"
            "|---|---|---|---|---|---|\n" + rows)


# Published recovery milestones, quoted from the Master proposal text (docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx
# — the Revised assignment carries none of these figures). They are a reference point for reading our own
# counts, NOT results of this lab: curve, device, leak model and budget differ, so the table says explicitly
# what can and cannot be compared.
MILESTONES = [
    ("PuTTY P-521 nonce bias (CVE-2024-31497)", "ECDSA P-521, nonce bị bias khi ký",
     "~60 chữ ký có thể lộ khóa", "D3: corpus chữ ký bias 9-bit trên P-521 (synthetic) + D7 dossier CVE-2024-31497",
     "Không đồng nhất: đồ án không tái hiện PuTTY; chỉ so sánh về **cỡ mẫu** của cơ chế bias nonce"),
    ("Minerva (CVE-2019-14318 và các advisory liên quan)", "Timing ECDSA/EdDSA trên smartcard, dịch vụ ký dùng chung",
     "~500 / 1200 / 2100 chữ ký (mô phỏng / thư viện / smartcard)",
     "Track F: đo timing local, effect size + CI; D6 có trace synthetic và record OpenSSL detection-level (null)",
     "Chỉ so sánh khi cùng leak model và cùng ngưỡng đo; số công bố không dùng làm mục tiêu đạt được"),
    ("TPM-FAIL", "Timing trên TPM, tấn công từ mạng",
     "~40 000 chữ ký; Minerva giảm còn ~900 chữ ký trên cùng bộ dữ liệu TPM-FAIL",
     "Track F: so sánh leak trước/sau vá trên cùng runner",
     "So sánh **chiều hướng** (chênh trước/sau vá trên cùng runner), không so sánh số tuyệt đối"),
]


def _milestones_table() -> str:
    rows = "".join(f"| {a} | {b} | {c} | {d} | {e} |\n" for a, b, c, d, e in MILESTONES)
    return ("### 4.0.2 So sánh với mốc công bố\n\n"
            "Số ở cột 3 **trích từ bản đề xuất** `docs/spec/Proposal_Master_Topic14_ECC_Format_v2.docx` (mục “Bối cảnh "
            "học thuật” của Track F, mục 5.1.4 và bảng 8.1); bản đề bài `docs/spec/Topic_14_..._Revised.docx` "
            "**không** có các con số này. Chính bản đề xuất ghi ở phần “Ghi chú về nguồn” rằng số liệu Minerva và "
            "TPM-FAIL lấy từ bản tóm tắt tìm kiếm và cần đối chiếu với bản gốc; việc đối chiếu ấy đã làm ngày "
            "20/12/2026 và ghi ở mục 10.8 (cả ba con số khớp bản gốc, riêng con số 900 nằm trong bài Minerva chứ "
            "không nằm trong bản arXiv của TPM-FAIL). Cột 4–5 nói rõ đồ án này có gì để so và không so được gì.\n\n"
            "| mốc công bố | loại rò rỉ | số lượng đã công bố | trong đồ án này | có so sánh được không |\n"
            "|---|---|---|---|---|\n" + rows)


def _figures_markdown(fig_dir: Path) -> str:
    captions = {
        "baseline-scaling.png": "Baseline A — median group operations vs √n",
        "cve-status.png": "Trạng thái tái hiện 7 CVE (D7)",
        "corpus-coverage.png": "Số artifact của corpus D1–D8",
        "track-e-success-vs-n.png": "Track E — success rate theo N (95% CI)",
        "track-d-success-vs-q.png": "Track D — success rate theo ngân sách truy vấn Q (95% CI)",
        "track-d-queries.png": "Track D — chi phí truy vấn trước/sau vá",
        "architecture-zones.png": "Kiến trúc hệ thống — phân vùng (zones)",
        "system-topology.png": "Topology triển khai (compose profiles)",
        "transaction-flow.png": "Luồng lệnh swap: edge → API → chain",
        "model-overview.png": "Mô hình tổng quát đồ án — chín bước × bốn track tấn công, W_eff và vòng lặp bằng chứng",
    }
    if not fig_dir.exists():
        return ""
    parts = []
    for p in sorted(fig_dir.glob("*.png")):
        if p.name not in captions:  # hình mới không có caption thì build dừng, không lên báo cáo với tên tệp
            raise ValueError(f"{fig_dir}/{p.name}: chưa có caption trong _figures_markdown")
        parts.append(f"![{captions[p.name]}](figures/{p.name})\n\n*{captions[p.name]}*\n")
    return "\n".join(parts)


def _ablation_table(root: Path) -> str:
    """The Track E ablation table, rendered from the committed result file — never typed by hand.

    `lab.track_e.ablation` imports `fpylll` lazily (only the functions that run an attack need it), so this
    call works on a host without the C toolchain. The file is found by glob (its name carries the run date,
    so the newest run wins); a missing result file is a hard error, never an empty table.
    """
    from lab.track_e.ablation import ablation_table

    data_dir = Path(root) / "docs" / "experiments" / "data"
    files = sorted(data_dir.glob("track-e-ablation-*.json"))
    if not files:
        raise FileNotFoundError(f"{data_dir}/track-e-ablation-*.json: chưa có kết quả ablation")
    return ablation_table(files[-1])


def _cve_count(d7: Path) -> int:
    """Number of CVE dossiers in D7 — the chapter title and prose take the number from the data, never from a constant."""
    return len(list(d7.glob("CVE-*.json"))) if d7.exists() else 0


def _corpus_range(reg: Path) -> str:
    """`D1–D8` from the registry entry ids (falls back to the committed range when the registry is missing)."""
    try:
        ids = [int(e["id"][1:]) for e in json.loads(reg.read_text(encoding="utf-8"))["entries"]]
        return f"D{min(ids)}–D{max(ids)}"
    except (OSError, ValueError, KeyError, TypeError):
        return "D1–D8"


def build_thesis(root: Path) -> str:
    root = Path(root)
    d7 = root / "data" / "public-corpus" / "D7"
    reg = root / "data" / "public-corpus" / "registry.json"
    runs = committed_runs(root)  # evidence/run-index.json — never runs/, which a clean clone does not have
    tsum = track_summary(runs)
    n_cve = _cve_count(d7)
    chapters = list(CHAPTERS)
    chapters[5] = f"CVE lịch sử ({n_cve} CVE)"
    corpus_range = _corpus_range(reg)
    reg_generated_at, reg_artifacts = _registry_meta(reg)
    prose = _load_prose(root)
    csum = cve_summary(d7)

    def body(n: int) -> str:
        """Chapter n (1-based) narrative; falls back to the author-prose marker when the file is missing."""
        return prose.get(n, _AUTHOR)

    out = ["# Báo cáo: ECC Cryptanalysis & Implementation Failure Engineering",
           "\n**Khung báo cáo 40–60 trang** — cấu trúc + bảng số **thật** từ artifact. Văn xuôi diễn giải "
           "do tác giả biên soạn; các mục còn mở được đánh dấu `<!-- PENDING:… -->` và liệt kê ở phụ lục 10.2 "
           "để tác giả hoàn thiện. Mọi số liệu truy được tới `evidence/` và `data/public-corpus/`; không chứa "
           "private key. Báo cáo dài **{{REPORT_WORDS}} từ** (đếm bằng `len(md.split())`, cùng cách đếm mà "
           "`docs/report/README.md` ghi); số trang phụ thuộc định dạng nộp nên "
           "báo cáo không tự nhận một con số trang — cách quy đổi và **số trang đo được** ghi ở `docs/report/README.md`, "
           "còn `scripts/docs/export_report.py` xuất chính `report.md` ra `.docx`/`.pdf` và đo số trang thật của PDF "
           "(log đo ở `docs/report/verification/report-export-w14-2026-12-20.txt`).\n"]

    out.append(f"\n## 1. {CHAPTERS[0]}\n\nBối cảnh, mục tiêu, phạm vi (sàn swap EVM cục bộ + lab ECC 4 track + {n_cve} CVE).\n")
    out.append(body(1))

    out.append(f"\n## 2. {CHAPTERS[1]}\n\nĐường cong elliptic, ECDLP, ECDH, ECDSA, HNP.\n")
    out.append(body(2))

    # Every generated block carries a number, like every prose section does: `2.10` follows the prose's
    # `2.9`, and the head-of-chapter tables of chapters 4 and 6 are numbered `4.0.x` / `6.0.x` because the
    # prose section that explains them (`4.0`, `6.0`) is emitted before them (`_split_head`).
    out.append("\n### 2.10 Bảng work factor hiệu dụng (W_eff)\n\n")
    out.append("`W_eff = min{W_ECDLP, W_curve, W_nonce, W_oracle, W_side-channel, W_fault, W_verifier}`. "
               "Bảng dưới là **model estimate** từ tham số đại diện, không phải số đo; số đo nằm ở `evidence/` "
               "và `data/public-corpus/`.\n\n")
    out.append(_work_factor_table())

    out.append(f"\n## 3. {CHAPTERS[2]}\n\nPhân loại thất bại triển khai: invalid-curve, small-subgroup, biased-nonce, "
               "timing, signature malleability.\n")
    out.append(body(3))

    out.append(f"\n## 4. {CHAPTERS[3]}\n\nTrack D (invalid-curve/subgroup), E (HNP biased nonce), F (timing), "
               "G (verifier policy).\n")
    head4, rest4 = _split_head(body(4))
    if head4:
        out.append(head4)
    rows = "".join(f"| {t} | {sum(st.values())} | {st} |\n" for t, st in sorted(tsum.items()))
    out.append("| track | tổng run | theo status |\n|---|---|---|\n" + rows)

    out.append("\n### 4.0.1 Vòng lặp đề bài: tấn công → đổi parameter → tấn công lại\n\n")
    out.append("Mỗi profile là **một file parameter** (`deploy/profiles/<profile>.yaml`). Tấn công giữ nguyên "
               "(solver, corpus, seed, ngân sách) ở cả hai lần; khác biệt chỉ đến từ parameter. "
               "`make cycle TRACK=D` chạy cả vòng và chấm: `fixed_verified` / `not_fixed` / `attack_never_worked` / "
               "`inconclusive`.\n\n")
    cyc = [r for r in runs if r.get("profile") == "cycle"]
    out.append("| track | run cycle | verdict |\n|---|---|---|\n")
    out.append("".join(f"| {r['track']} | {r['run_id']} | {r['outcome']} |\n" for r in cyc) or
               "| — | (chưa có run cycle trong `evidence/run-index.json`; chạy `make cycle TRACK=<D|E|F|G>` "
               "rồi `python evidence/extract_evidence.py`) | — |\n")
    out.append("\n" + _milestones_table())
    out.append(rest4)

    out.append(f"\n## 5. {CHAPTERS[4]}\n\nBaseline A (ECDLP toy), B (weak curve Pohlig–Hellman), C (nonce reuse).\n")
    out.append(body(5))

    out.append(f"\n## 6. {chapters[5]}\n\nDanh sách {n_cve} CVE lịch sử với trạng thái thực và so sánh vulnerable/fixed.\n")
    head6, rest6 = _split_head(body(6))
    if head6:
        out.append(head6)
    out.append(_cve_table(d7))
    out.append("\n### 6.0.1 So sánh vulnerable/fixed\n")
    out.append(render_markdown(comparison(d7)))
    out.append(rest6)

    out.append(f"\n## 7. {chapters[6]}\n\nCorpus {corpus_range} (nhãn historical/synthetic/ctf-style), backup/restore, "
               "clean-rebuild, compose profiles, CI.\n")
    out.append(_registry_table(reg))
    out.append(body(7))

    out.append(f"\n## 8. {CHAPTERS[7]}\n\nThống kê: success rate theo N/Q, CI 95%, p-value, đo trước/sau vá cùng ngân sách "
               f"(xem các gate Q1–Q6). Tổng số run: {len(runs)}.\n")
    out.append("### 8.0 Biểu đồ từ artifact\n\n")
    out.append(_figures_markdown(root / "docs" / "report" / "figures"))
    out.append(body(8))

    out.append(f"\n## 9. {CHAPTERS[8]}\n\nĐóng góp, giới hạn (host Linux aarch64 không đủ chuẩn ~300 ns cho CVE timing; "
               "P-521 recovery compute-bound; OpenSSL mới đo detection-level null trong D6, dossier `blocked`), "
               "hướng mở rộng.\n")
    out.append(body(9))

    out.append(f"\n## 10. {CHAPTERS[9]}\n\nChỉ mục bằng chứng: `evidence/` (bản biên tập trong repo của `runs/<run_id>/`, "
               "manifest + artifact công khai, không ground truth), `data/public-corpus/D7/*.json`, `registry.json`, "
               "gate docs `docs/experiments/acceptance.md` (và `track-*.md`), ADR `docs/adr/`. "
               "Dashboard chỉ đọc: `lab.reporting.dashboard`.\n")
    out.append(body(10))

    md = "\n".join(out) + "\n"

    # Every token in the prose is resolved from the data on disk; an unresolved one is a build error,
    # never a placeholder shipped into the report.
    idx = _evidence_index(root)
    tokens = {
        "{{CORPUS_RANGE}}": corpus_range,
        "{{REGISTRY_GENERATED_AT}}": reg_generated_at,
        "{{REGISTRY_ARTIFACTS}}": str(reg_artifacts),
        "{{N_CVE}}": str(n_cve),
        "{{N_REPRODUCED}}": str(csum.get("reproduced", 0)),
        "{{N_PARTIAL}}": str(csum.get("partially_reproduced", 0)),
        "{{N_LITERATURE}}": str(csum.get("literature_only", 0)),
        "{{N_BLOCKED}}": str(csum.get("blocked", 0)),
        "{{PENDING_TABLE}}": _pending_table(prose),
        "{{TRACK_D_Q_SWEEP}}": _track_d_q_sweep(root),
        "{{ABLATION_TABLE}}": _ablation_table(root),
        "{{P256_CRT_TABLE}}": _p256_crt_table(root),
        "{{LATTICE_PROFILE_TABLE}}": _lattice_profile_table(root),
        "{{GUARD_TESTS}}": _guard_tests(root),
        "{{EVIDENCE_RULES}}": _evidence_rules(root),
        "{{EVIDENCE_TABLE}}": _evidence_table(root),
        "{{EVIDENCE_SUMMARY}}": _evidence_summary(root),
        "{{EVIDENCE_COUNTS}}": _evidence_counts(idx),
        "{{EVIDENCE_PROVENANCE}}": _evidence_provenance(idx),
    }
    for token, value in tokens.items():
        md = md.replace(token, value)
    # Self-consistent word count: the placeholder stands for the grouped number, which is one whitespace-
    # delimited token below 1 000 words and two above it, so the count is iterated to its fixed point instead
    # of assumed — the header states the number `len(md.split())` really gives on the finished text.
    words = len(md.split())
    for _ in range(4):
        final = md.replace("{{REPORT_WORDS}}", _group_int(words))
        if len(final.split()) == words:
            break
        words = len(final.split())
    else:
        raise ValueError("word count did not converge")
    md = final
    if "{{" in md:
        left = sorted({m.group(0) for m in re.finditer(r"\{\{[^}\n]*\}\}?", md)})
        raise ValueError("unresolved token(s) in report: " + ", ".join(left))
    return md


def write_thesis(root: Path, out: Path | None = None) -> Path:
    out = out or Path(root) / "docs" / "report" / "report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_thesis(root), encoding="utf-8")
    return out


if __name__ == "__main__":
    print(write_thesis(Path(__file__).resolve().parents[2]))
