#!/usr/bin/env python3
"""Regenerate `docs/report/verification/cve-reference-check-2026-12-19.txt` from committed inputs.

Inputs, all committed so that anyone can rebuild the log:
  * `docs/report/verification/nvd-2026-12-19/CVE-*.json` — the seven raw NVD API 2.0 responses;
  * `data/public-corpus/D7/CVE-*.json` — the seven dossiers this pass checks.

Everything a response or a dossier states is read from those files: both hashes, the API timestamp,
`published` / `lastModified` / `vulnStatus`, the English description, the vulnerable CPE matches with their
version bounds, every NVD weakness value, the dossier's `affected` / `fixed` / `cwe` / `status`, the CWE
comparison table and the declared inference. Hand-written, because no file states them: the per-CVE
verdicts, the OSV/npm reading, the correction note and the list of what this pass did not check.

Run from anywhere: `python3 scripts/docs/gen_cve_reference_log.py`.
"""

import hashlib
import json
import pathlib
import textwrap

ROOT = pathlib.Path(__file__).resolve().parents[2]
NVD = ROOT / "docs" / "report" / "verification" / "nvd-2026-12-19"
DOSSIERS = ROOT / "data" / "public-corpus" / "D7"
OUT = ROOT / "docs" / "report" / "verification" / "cve-reference-check-2026-12-19.txt"

#: The keyword that picks a CVE's own component out of all its vulnerable CPE matches.
COMPONENT_KEYS = {
    "CVE-2015-7940": ("bouncycastle",),
    "CVE-2016-9121": ("go-jose",),
    "CVE-2019-9155": ("openpgp",),
    "CVE-2024-31497": ("putty",),
    "CVE-2024-13176": ("openssl",),
    "CVE-2026-26007": ("cryptography",),
    "CVE-2026-33895": ("forge",),
}

#: What this pass concluded per CVE, and why — the one thing no response states.
VERDICTS = {
    "CVE-2015-7940": ("khớp",
                      "affected = NVD versionEndIncluding 1.50; fixed = mô tả NVD \"before 1.51\"."),
    "CVE-2016-9121": ("khớp",
                      "affected `<1.0.4` tương đương NVD versionEndIncluding 1.0.3; fixed = mô tả NVD "
                      "\"before 1.0.4\"."),
    "CVE-2019-9155": ("affected khớp, fixed còn bất đồng",
                      "NVD chỉ nêu `<=4.2.0` bị ảnh hưởng và không nêu bản vá; OSV ghi fixed 4.3.0."),
    "CVE-2024-31497": ("khớp",
                       "NVD versionStartIncluding 0.68 + versionEndExcluding 0.81 = `0.68-0.80`; fixed 0.81."),
    "CVE-2024-13176": ("khớp",
                       "bảy khoảng CPE của NVD trùng từng khoảng trong `affected`; bảy bản vá trùng `fixed`."),
    "CVE-2026-26007": ("khớp",
                       "NVD versionEndExcluding 46.0.5 = `<46.0.5`; mô tả NVD \"Prior to 46.0.5\"."),
    "CVE-2026-33895": ("khớp cận trên",
                       "NVD versionEndIncluding 1.3.3 và mô tả \"Prior to version 1.4.0\"; cận dưới `0.7.4` "
                       "không có trong bản ghi NVD (giá trị của chính dossier)."),
}

HEADER = """Đối chiếu lại bảy bản ghi CVE của corpus D7 với nguồn công khai — 19/12/2026.

Mục đích: đề bài (bản Revised, mục 19) yêu cầu ghi lại ngày truy xuất cùng phiên bản affected/fixed chính
xác của những gì dùng trong thí nghiệm. Lần đối chiếu này do chính tác giả thực hiện trong đợt rà soát
độc lập thứ tám; nó kiểm ranh giới phiên bản và phân loại CWE ghi trong `data/public-corpus/D7/*.json`,
và **không** dựng lại bản nào, không chạy lại phép đo nào.

Lệnh (chạy trên host đo, 19/12/2026):
  1. `GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE>` cho cả bảy CVE, cách nhau 7 giây
     (giới hạn tần suất của NVD khi không có API key). Bảy phản hồi thô được commit trong
     `docs/report/verification/nvd-2026-12-19/`.
  2. `POST https://api.osv.dev/v1/query` với `{"package": {"name": "openpgp", "ecosystem": "npm"},
     "version": "4.2.0"}` cho CVE-2019-9155.
  3. `GET https://registry.npmjs.org/openpgp` với `Accept: application/vnd.npm.install-v1+json` (packument
     rút gọn) để biết các bản 4.x đã phát hành.

Tệp này được sinh bằng `scripts/docs/gen_cve_reference_log.py` từ chính bảy phản hồi thô ở bước 1 và bảy
hồ sơ trong corpus; các kết luận, khối OSV/npm và khối đính chính là do người viết đối chiếu, không phải
do script suy ra.

Mỗi khối dưới đây ghi hai giá trị băm của phản hồi mà nó trích: `sha256 phản hồi` là băm của chính tệp đã
commit, còn `sha256 chuẩn hoá` là băm của cùng phản hồi sau khi bỏ trường `timestamp` rồi chuẩn hoá bằng
`json.dumps(..., sort_keys=True, separators=(",", ":"))`. Trường `timestamp` đổi theo từng request, nên
`sha256 phản hồi` **không** tái lập được khi truy xuất lại; `sha256 chuẩn hoá` thì tái lập được.
"""

CORRECTIONS = """Đính chính (đợt rà soát độc lập thứ chín, 19/12/2026) — ba lỗi của chính lần đối chiếu này đã được sửa:
  1. Câu "ai truy xuất lại cùng endpoint có thể đối chiếu từng byte" là sai, vì phản hồi của NVD API 2.0
     chứa trường `timestamp` đổi theo từng request. Bảy phản hồi thô nay được commit trong
     `docs/report/verification/nvd-2026-12-19/` và mỗi khối ghi thêm `sha256 chuẩn hoá`. Kiểm chứng: truy
     xuất lại cả bảy bản ghi lúc 14:17–14:18 ngày 19/12/2026 (cách nhau 7 giây) cho 7/7 `sha256 chuẩn hoá`
     trùng với bản đã commit và 7/7 `sha256 phản hồi` khác.
  2. Khối CVE-2015-7940 ghi thiếu: NVD gán cho CVE này cả `CWE-200` lẫn `CWE-310` (cùng nhóm Primary),
     không chỉ `CWE-200`. Bảng tổng hợp CWE dưới đây giờ được sinh từ chính phản hồi, không chép tay.
  3. Câu "OSV lists v4.2.0 as the last affected release" trong `attempt.reason` / `evidence.notes` của
     `data/public-corpus/D7/CVE-2019-9155.json` là sai — OSV ghi `fixed 4.3.0`, nên bản bị ảnh hưởng cuối
     cùng theo OSV là 4.2.2 — và đã được sửa trong corpus cùng đợt: hồ sơ khai báo `fixed` là suy luận của
     tác giả trong `provenance.inference` và liệt kê advisory OSV trong `provenance.sources`.
"""

NOT_CHECKED = """Những gì lần đối chiếu này **không** kiểm:
  - Không dựng lại bản nào, không chạy lại phép đo nào, không kiểm lại cache đã commit.
  - Không kiểm cận dưới `0.7.4` của node-forge (CVE-2026-33895): bản ghi NVD không có cận dưới.
  - Không kiểm bản ghi nào ngoài bảy CVE của corpus; nguồn [13] (CVE-2024-1544) của đề bài không có hồ sơ
    trong corpus nên không được đối chiếu ở đây.
  - Không đối chiếu `evidence.relative_path` của từng hồ sơ với nội dung tệp bằng chứng.
  - Không kiểm lại nội dung bảy phản hồi thô đã commit: chúng không đổi kể từ lần truy xuất 13:12.
"""


def canonical_sha256(body: dict) -> str:
    """Hash of a response with the per-request `timestamp` removed — the value that does reproduce."""
    stable = {k: v for k, v in body.items() if k != "timestamp"}
    return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def wrap(text: str, indent: str = "  ", width: int = 118) -> str:
    return "\n".join(textwrap.wrap(text, width=width, initial_indent=indent,
                                   subsequent_indent=indent + "  "))


def weaknesses(cve: dict) -> list[str]:
    """Every CWE value NVD assigns, across all weakness groups and every description in them."""
    return sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])})


def vulnerable_matches(cve: dict) -> list[dict]:
    """Every CPE match NVD marks vulnerable, from both the flat and the nested configuration shapes."""
    matches = []
    for node in cve.get("configurations", []):
        for child in node.get("nodes", [node]):
            matches += [m for m in child.get("cpeMatch", []) if m.get("vulnerable")]
    return matches


def load(cve_id: str) -> tuple[dict, dict, dict, bytes]:
    """(raw response, the CVE record inside it, the dossier, the committed bytes) for one CVE."""
    raw_bytes = (NVD / f"{cve_id}.json").read_bytes()
    raw = json.loads(raw_bytes)
    dossier = json.loads((DOSSIERS / f"{cve_id}.json").read_text())
    return raw, raw["vulnerabilities"][0]["cve"], dossier, raw_bytes


def block(cve_id: str) -> str:
    raw, cve, dossier, raw_bytes = load(cve_id)
    weak = weaknesses(cve)
    matches = vulnerable_matches(cve)
    relevant = [m for m in matches if any(k in m["criteria"] for k in COMPONENT_KEYS[cve_id])]
    desc = next(d["value"] for d in cve["descriptions"] if d["lang"] == "en")
    verdict, why = VERDICTS[cve_id]

    lines = [f"{cve_id} — {dossier['component']} (dossier: status = {dossier['status']})"]
    lines.append(f"  API timestamp   : {raw['timestamp']}")
    lines.append(f"  sha256 phản hồi: {hashlib.sha256(raw_bytes).hexdigest()}")
    lines.append(f"  sha256 chuẩn hoá: {canonical_sha256(raw)}")
    lines.append(f"  NVD published   : {cve['published']}   lastModified: {cve['lastModified']}   "
                 f"vulnStatus: {cve['vulnStatus']}")
    lines.append(wrap(f"NVD mô tả (en, cắt bớt): {desc[:220]}" + ("…" if len(desc) > 220 else "")))
    lines.append(f"  NVD CPE (sản phẩm): {len(relevant)} khớp sản phẩm / {len(matches)} CPE vulnerable "
                 f"tổng cộng")
    for m in relevant:
        bounds = ", ".join(f"{k} = {m[k]}" for k in
                           ("versionStartIncluding", "versionStartExcluding",
                            "versionEndIncluding", "versionEndExcluding") if k in m)
        lines.append(wrap(f"{m['criteria']}  [{bounds}]", indent="    "))
    lines.append(f"  NVD weaknesses  : {', '.join(weak) if weak else '(không có)'}")
    lines.append(wrap(f"dossier         : affected = {dossier['affected']!r}   fixed = {dossier['fixed']!r}   "
                      f"cwe = {dossier['cwe']!r}"))
    lines.append(wrap(f"Kết luận        : {verdict} — {why}"))
    cwe_note = ("trùng NVD" if dossier["cwe"] in weak
                else f"dossier ghi {dossier['cwe']}, NVD ghi {', '.join(weak)} — khác phân loại, "
                     f"không khác phiên bản")
    lines.append(wrap(f"CWE             : {cwe_note}"))
    return "\n".join(lines)


def cwe_table() -> str:
    """The dossier-vs-NVD CWE summary, read from both sides instead of transcribed."""
    rows, differing = [], []
    for cve_id in sorted(VERDICTS):
        _, cve, dossier, _ = load(cve_id)
        weak = weaknesses(cve)
        same = dossier["cwe"] in weak
        if not same:
            differing.append(dossier["cwe"])
        rows.append(f"  {cve_id:<15} dossier {dossier['cwe']:<8} NVD {', '.join(weak)}"
                    + ("   (trùng)" if same else ""))
    others = ", ".join(f"`{c}`" for c in sorted(set(differing)))
    rows.append(wrap(f"{len(differing)} hồ sơ ghi CWE khác với NVD ({others}); đây là khác biệt phân loại, "
                     "không phải khác biệt phiên bản, và không có phép đo nào phụ thuộc vào trường `cwe`."))
    return "\n".join(rows)


def osv_block() -> str:
    """The extra pass for the one CVE NVD leaves without a fixed version, with what the dossier declares."""
    dossier = json.loads((DOSSIERS / "CVE-2019-9155.json").read_text())
    declared = "\n".join(wrap(f"{field} = {why!r}", indent="    ")
                         for field, why in dossier["provenance"]["inference"].items())
    sources = "\n".join(wrap(source, indent="    ") for source in dossier["provenance"]["sources"])
    return "\n".join([
        "CVE-2019-9155 — đối chiếu thêm bằng OSV và npm (vì NVD không nêu bản vá):",
        wrap("OSV trả về `GHSA-77jf-fjjf-xcww` (alias CVE-2019-9155), summary \"Invalid Curve Attack in "
             "openpgp\", khoảng SEMVER `introduced 0 → fixed 4.3.0`. Cùng lúc đó npm có 4.2.0, 4.2.1, 4.2.2 "
             "rồi mới tới 4.3.0, tức hai bản 4.2.1 và 4.2.2 vẫn nằm trong khoảng bị ảnh hưởng theo OSV, và "
             "bản bị ảnh hưởng cuối cùng theo OSV là 4.2.2."),
        wrap(f"Dossier giữ `affected = {dossier['affected']!r}` (trùng NVD) và `fixed = {dossier['fixed']!r}`. "
             f"Không nguồn nào nêu {dossier['fixed']}, nên hồ sơ khai báo nó là suy luận của tác giả trong "
             f"`provenance.inference`:"),
        declared,
        wrap("và `provenance.sources` của hồ sơ là:"),
        sources,
        wrap(f"Báo cáo (mục 6.1.2 và 6.5) ghi cả hai cách đọc thay vì chọn một cách âm thầm; hồ sơ ở trạng "
             f"thái `{dossier['status']}` nên không phép đo nào phụ thuộc vào giá trị `fixed` này."),
    ])


def main() -> None:
    parts = [HEADER.rstrip("\n"),
             "\n\n".join(block(cve_id) for cve_id in sorted(VERDICTS)),
             osv_block(),
             "Bảng tổng hợp CWE (dossier so với NVD):\n" + cwe_table(),
             CORRECTIONS.rstrip("\n"),
             NOT_CHECKED.rstrip("\n")]
    text = "\n\n".join(parts) + "\n"
    OUT.write_text(text, encoding="utf-8")
    over = [(i, len(line)) for i, line in enumerate(text.splitlines(), 1) if len(line) > 120]
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text.splitlines())} lines, {len(text)} bytes); "
          f"lines over 120 columns: {over or 'none'}")


if __name__ == "__main__":
    main()
