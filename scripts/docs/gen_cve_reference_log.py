#!/usr/bin/env python3
"""Regenerate `docs/report/verification/cve-reference-check-2026-12-19.txt` from committed inputs.

Inputs, all committed so that anyone can rebuild the log:
  * `docs/report/verification/nvd-2026-12-19/CVE-*.json` — the seven raw NVD API 2.0 responses;
  * `docs/report/verification/osv-2026-12-19/GHSA-77jf-fjjf-xcww.json` — the raw OSV record for the one CVE
    NVD leaves without a fixed version;
  * `docs/report/verification/npm-2026-12-19/openpgp-packument.json` — the abbreviated npm packument that
    says which releases exist between the two sources' bounds;
  * `docs/report/verification/cert-2026-12-19/VU-725167.html` and
    `docs/report/verification/ghsa-2026-12-19/GHSA-q67f-28xg-22rw.json` — the CERT/CC note and the
    repository advisory that carry the lower bound NVD does not have;
  * `data/public-corpus/D7/CVE-*.json` — the seven dossiers this pass checks.

Everything a response or a dossier states is read from those files: both hashes, the API timestamp,
`published` / `lastModified` / `vulnStatus`, the English description, the vulnerable CPE matches with their
version bounds, every NVD weakness value, the dossier's `affected` / `fixed` / `cwe` / `status`, the CWE
comparison table, the OSV record and the npm version list. Hand-written, because no file states them: the
per-CVE verdicts, the sentence that says how the two sources are combined, the correction notes and the list
of what this pass did not check.

Run from anywhere: `python3 scripts/docs/gen_cve_reference_log.py`.
"""

import hashlib
import html
import json
import pathlib
import re
import textwrap

ROOT = pathlib.Path(__file__).resolve().parents[2]
NVD = ROOT / "docs" / "report" / "verification" / "nvd-2026-12-19"
OSV = ROOT / "docs" / "report" / "verification" / "osv-2026-12-19"
NPM = ROOT / "docs" / "report" / "verification" / "npm-2026-12-19"
CERT = ROOT / "docs" / "report" / "verification" / "cert-2026-12-19"
GHSA = ROOT / "docs" / "report" / "verification" / "ghsa-2026-12-19"
DOSSIERS = ROOT / "data" / "public-corpus" / "D7"
OUT = ROOT / "docs" / "report" / "verification" / "cve-reference-check-2026-12-19.txt"

#: The weakness source an NVD record names, spelled the way the log and the dossier notes spell it.
SOURCE_LABELS = {
    "nvd@nist.gov": "NVD",
    "security-advisories@github.com": "GitHub",
    "openssl-security@openssl.org": "OpenSSL CNA",
}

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

#: The structured bounds a CPE match can carry — the keys a verdict is allowed to quote.
BOUND_KEYS = ("versionStartIncluding", "versionStartExcluding",
              "versionEndIncluding", "versionEndExcluding")

#: What this pass concluded per CVE, and why — the one thing no response states.
VERDICTS = {
    "CVE-2015-7940": ("khớp",
                      "affected = NVD versionEndIncluding 1.50; fixed = mô tả NVD \"before 1.51\"."),
    "CVE-2016-9121": ("khớp",
                      "affected `<1.0.4` tương đương NVD versionEndIncluding 1.0.3; fixed = mô tả NVD "
                      "\"before 1.0.4\"."),
    "CVE-2019-9155": ("affected theo NVD, fixed theo OSV",
                      "NVD chỉ nêu `<=4.2.0` bị ảnh hưởng và không nêu bản vá; OSV ghi fixed 4.3.0, nên "
                      "`fixed` của hồ sơ là giá trị của OSV còn `affected` là của NVD — hai bản 4.2.1 và "
                      "4.2.2 nằm giữa hai nguồn và hồ sơ không tự đóng khoảng trống ấy."),
    "CVE-2024-31497": ("khớp",
                       "NVD versionStartIncluding 0.68 + versionEndExcluding 0.81 = `0.68-0.80`; fixed 0.81."),
    "CVE-2024-13176": ("khớp",
                       "bảy khoảng CPE của NVD trùng từng khoảng trong `affected`; bảy bản vá trùng `fixed`."),
    "CVE-2026-26007": ("khớp",
                       "NVD versionEndExcluding 46.0.5 = `<46.0.5`; mô tả NVD \"Prior to 46.0.5\"."),
    "CVE-2026-33895": ("khớp",
                       "NVD versionEndIncluding 1.3.3 và mô tả \"Prior to version 1.4.0\"; cận dưới `0.7.4` "
                       "và bản vá `1.4.0` lấy từ CERT/CC VU#725167 và advisory GHSA-q67f-28xg-22rw (khối "
                       "đối chiếu thêm bên dưới)."),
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
  2. `GET https://api.osv.dev/v1/vulns/GHSA-77jf-fjjf-xcww` cho CVE-2019-9155 (bản ghi OSV, alias
     CVE-2019-9155). Phản hồi thô được commit trong `docs/report/verification/osv-2026-12-19/`.
  3. `GET https://registry.npmjs.org/openpgp` với `Accept: application/vnd.npm.install-v1+json` (packument
     rút gọn) để biết các bản 4.x đã phát hành. Phản hồi thô được commit trong
     `docs/report/verification/npm-2026-12-19/`.
  4. `curl -sL --compressed https://kb.cert.org/vuls/id/725167` cho CVE-2026-33895 (CERT/CC VU#725167, trang
     HTML). Phản hồi thô được commit trong `docs/report/verification/cert-2026-12-19/`.
  5. `GET https://api.github.com/advisories/GHSA-q67f-28xg-22rw` cho CVE-2026-33895 (advisory của repo
     node-forge). Phản hồi thô được commit trong `docs/report/verification/ghsa-2026-12-19/`.

Tệp này được sinh bằng `scripts/docs/gen_cve_reference_log.py` từ chính bảy phản hồi thô ở bước 1, bốn phản
hồi thô ở bước 2–5 và bảy hồ sơ trong corpus; các kết luận từng CVE, câu nói cách ghép hai nguồn, khối đính
chính và danh sách những gì không kiểm là do người viết đối chiếu, không phải do script suy ra.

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
     tác giả trong `provenance.inference` và liệt kê advisory OSV trong `provenance.sources`. Cách sửa ấy
     đã bị đợt mười thay bằng giá trị của chính OSV (mục 4a dưới đây); mục này chỉ còn là lịch sử.

Đính chính (đợt rà soát độc lập thứ mười, 19/12/2026) — ba điều của chính lần đối chiếu này đã đổi:
  4. a. `fixed` của CVE-2019-9155 không còn là suy luận của tác giả: hồ sơ giữ giá trị OSV ghi (`4.3.0`),
        `provenance.inference` bị bỏ, và `provenance.note` nói rõ `affected` là cận của NVD còn `fixed` là
        của OSV, cùng khoảng trống 4.2.1/4.2.2 giữa hai nguồn. Trước đó hồ sơ giữ `4.2.1`, một giá trị
        không nguồn nào nêu và còn bị chính advisory mà hồ sơ trích dẫn phủ định.
     b. Khối OSV/npm không còn chép tay: nó được sinh từ hai phản hồi thô đã commit (bước 2–3), kèm
        `sha256` và kích thước của từng tệp, và in nguyên văn `provenance.note` của hồ sơ.
     c. Bốn hồ sơ dùng `CWE-20` (CVE-2015-7940, CVE-2016-9121, CVE-2026-26007, CVE-2019-9155) giờ có
        `provenance.note` nêu đúng các CWE mà bản ghi NVD ghi và nguồn gán chúng; giá trị `cwe` của hồ sơ
        không đổi nên bảng tổng hợp CWE dưới đây không đổi.

Đính chính (đợt rà soát độc lập thứ mười một, 19/12/2026) — bốn điều của chính lần đối chiếu này đã đổi:
  5. a. Cận dưới `0.7.4` của CVE-2026-33895 không còn là giá trị không nguồn: khối đối chiếu thêm đọc
        CERT/CC VU#725167 và advisory GHSA-q67f-28xg-22rw từ hai phản hồi thô đã commit, nên kết luận của
        CVE ấy đổi từ "khớp cận trên" thành "khớp".
     b. Dòng CWE của ba CVE giữ đúng mã mà bản ghi NVD liệt kê không còn in "trùng NVD": nó nêu nguồn gán
        và loại (Primary/Secondary) đọc từ chính bản ghi, vì CVE-2024-13176 được OpenSSL CNA gán chứ không
        phải NVD.
     c. Danh sách "không kiểm" nêu bốn URL nguồn không phải NVD mà lần này không kiểm được, và khối OSV nói
        rõ URL `https://github.com/advisories/GHSA-77jf-fjjf-xcww` được dẫn xuất từ trường `id` của bản ghi
        OSV chứ không xuất hiện nguyên văn trong phản hồi.
     d. `provenance.note` của cả bảy hồ sơ giờ nêu đủ mọi mã CWE mà bản ghi NVD liệt kê, loại của từng nhóm
        điểm yếu và nguồn gán; ba hồ sơ trước đó không có note (CVE-2024-31497, CVE-2024-13176,
        CVE-2026-33895) đã có.

Đính chính (đợt rà soát độc lập thứ mười bốn, 20/12/2026) — tệp này được sinh lại từ chính các phản hồi thô đã
commit, vì hồ sơ CVE-2019-9155 đổi trạng thái:
  6. a. Hồ sơ `CVE-2019-9155` chuyển từ `literature_only` sang `partially_reproduced` sau khi đợt mười bốn dựng
        thật OpenPGP.js 4.2.0 và 4.3.0 và đo được oracle residue (`lab/cve/reproductions/openpgp_js.py`); dòng
        `dossier: status` của khối CVE ấy vì thế đổi theo hồ sơ. Bảy `sha256 phản hồi`, bảy `sha256 chuẩn hoá`,
        bốn băm của OSV/npm/CERT/GHSA và mọi ranh giới phiên bản đọc từ phản hồi thô không đổi.
     b. Câu "hồ sơ ở trạng thái `literature_only` nên không phép đo nào phụ thuộc vào giá trị `fixed` này" ở khối
        OSV chỉ đúng khi hồ sơ còn là `literature_only`. Nay nó được thay bằng câu đọc phiên bản hai bản dựng từ
        chính hồ sơ và nói rõ những gì lần đối chiếu này vẫn không kiểm; nếu hồ sơ không còn `attempt`, câu cũ
        vẫn được in, nên tệp này không thể mô tả sai một phép đo không tồn tại.

Đính chính (đợt mười lăm, 21/12/2026) — tệp này được sinh lại từ chính các phản hồi thô đã commit, vì hồ sơ
CVE-2026-26007 đổi trạng thái:
  7. a. Hồ sơ `CVE-2026-26007` chuyển từ `partially_reproduced` sang `reproduced` sau khi đợt mười lăm dựng
        witness off-subgroup thật — điểm bậc 2 `(0,1)` trên ba đường cong Koblitz — và đo nó trên
        `cryptography` 45.0.0 cùng control 46.0.5 (`lab/cve/reproductions/pyca_cryptography.py`); dòng
        `dossier: status` của khối CVE ấy vì thế đổi theo hồ sơ. Bảy `sha256 phản hồi`, bảy `sha256 chuẩn hoá`,
        bốn băm của OSV/npm/CERT/GHSA và mọi ranh giới phiên bản đọc từ phản hồi thô không đổi; lần đối chiếu này
        vẫn không dựng lại bản nào và không chạy lại phép đo nào.
"""

NOT_CHECKED = """Những gì lần đối chiếu này **không** kiểm:
  - Không dựng lại bản nào, không chạy lại phép đo nào, không kiểm lại cache đã commit.
  - Không kiểm bản ghi nào ngoài bảy CVE của corpus; nguồn [13] (CVE-2024-1544) của đề bài không có hồ sơ
    trong corpus nên không được đối chiếu ở đây.
  - Không đối chiếu `evidence.relative_path` của từng hồ sơ với nội dung tệp bằng chứng.
  - Không kiểm lại nội dung bảy phản hồi thô đã commit: chúng không đổi kể từ lần truy xuất 13:12.
  - Không truy xuất lại bốn phản hồi OSV/npm/CERT/GHSA sau lần lấy của chúng (OSV và npm lúc 16:30 UTC,
    CERT/CC và GHSA lúc 18:08 UTC ngày 19/12/2026); `sha256` trong hai khối đối chiếu thêm là băm của chính
    các tệp đã commit, không phải của một lần truy xuất lại.
  - Bốn URL nguồn không phải NVD trong `provenance.sources` không có phản hồi thô nào được commit và không
    nằm trong danh sách tham chiếu của bản ghi NVD, nên lần này không kiểm được chúng:
    `https://bugzilla.redhat.com/show_bug.cgi?id=1276272` (CVE-2015-7940),
    `https://go.googlesource.com/vulndb/+/a2c41878c4ef/data/reports/GO-2020-0010.yaml` (CVE-2016-9121),
    `https://cert.europa.eu/publications/security-advisories/2024-039/` (CVE-2024-31497),
    `https://groups.google.com/a/openssl.org/g/openssl-announce/c/kV3rF1Zd9RU` (CVE-2024-13176).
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


def verdict_sources() -> list[tuple[str, str, str]]:
    """Every value a hand-written verdict quotes, as `(cve, kind, value)`, read from the response it cites.

    A verdict is written by hand, but the values inside it are not: each structured bound has to be a bound
    of one of that CVE's own vulnerable CPE matches, and each quoted phrase has to be in the English
    description of the record. A value that is not there stops the build instead of being printed.
    """
    found: list[tuple[str, str, str]] = []
    for cve_id, (_, why) in VERDICTS.items():
        record = json.loads((NVD / f"{cve_id}.json").read_text())["vulnerabilities"][0]["cve"]
        matches = [m for m in vulnerable_matches(record)
                   if any(k in m["criteria"] for k in COMPONENT_KEYS[cve_id])]
        bounds = {(k, m[k]) for m in matches for k in BOUND_KEYS if k in m}
        description = next(d["value"] for d in record["descriptions"] if d["lang"] == "en")
        for key, value in re.findall(r"\b(version(?:Start|End)(?:Including|Excluding)) ([0-9][0-9.]*)", why):
            if (key, value) not in bounds:
                raise ValueError(f"{cve_id}: the verdict quotes {key} {value}, which its record does not carry")
            found.append((cve_id, "bound", f"{key} {value}"))
        for phrase in re.findall(r'"([^"]+)"', why):
            if phrase not in description:
                raise ValueError(f"{cve_id}: the verdict quotes {phrase!r}, which its description does not carry")
            found.append((cve_id, "description", phrase))
    return found


def check_verdict_sources() -> int:
    """Refuse to build a log whose verdicts drifted from the responses; say how many values were checked."""
    return len(verdict_sources())


def load(cve_id: str) -> tuple[dict, dict, dict, bytes]:
    """(raw response, the CVE record inside it, the dossier, the committed bytes) for one CVE."""
    raw_bytes = (NVD / f"{cve_id}.json").read_bytes()
    raw = json.loads(raw_bytes)
    dossier = json.loads((DOSSIERS / f"{cve_id}.json").read_text())
    return raw, raw["vulnerabilities"][0]["cve"], dossier, raw_bytes


def source_label(source: str) -> str:
    """How this log spells a weakness source: the CNA's name where it is one, the raw id otherwise."""
    return SOURCE_LABELS.get(source, source)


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
        bounds = ", ".join(f"{k} = {m[k]}" for k in BOUND_KEYS if k in m)
        lines.append(wrap(f"{m['criteria']}  [{bounds}]", indent="    "))
    lines.append(f"  NVD weaknesses  : {', '.join(weak) if weak else '(không có)'}")
    lines.append(wrap(f"dossier         : affected = {dossier['affected']!r}   fixed = {dossier['fixed']!r}   "
                      f"cwe = {dossier['cwe']!r}"))
    lines.append(wrap(f"Kết luận        : {verdict} — {why}"))
    # "trùng NVD" would name the wrong attributing source for a record whose CWE comes from a CNA, so the
    # comparison says which source assigned the value the dossier keeps.
    same = [w for w in cve.get("weaknesses", [])
            if dossier["cwe"] in {d["value"] for d in w.get("description", [])}]
    cwe_note = ("trùng giá trị mà bản ghi NVD liệt kê (nguồn gán: "
                + "; ".join(f"{source_label(w['source'])}, {w['type']}" for w in same) + ")"
                if same else
                f"dossier ghi {dossier['cwe']}, NVD ghi {', '.join(weak)} — khác phân loại, "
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


def _numeric_4x(v: str) -> bool:
    """A plain `4.x.y` npm version (the packument also carries pre-release tags, which have no place here)."""
    parts = v.split(".")
    return len(parts) == 3 and parts[0] == "4" and all(p.isdigit() for p in parts)


def _fixed_dependence(dossier: dict, between: list[str]) -> str:
    """What still rests on `fixed` — read from the dossier, so the sentence cannot outlive its measurement.

    While the dossier carried no attempt (it was `literature_only`) nothing in the lab consumed `fixed`. Since
    wave 14 the dossier carries the two OpenPGP.js builds it measured and the fixed leg IS this value, so the
    sentence names those builds and says what this pass still does not check. The generator refuses to print
    the measured shape unless the two builds are still the NVD bound and the OSV `fixed` value: a corpus that
    moved on would stop the build instead of being described wrongly.
    """
    attempt = dossier.get("attempt") or {}
    built_vuln = attempt.get("version")
    built_fixed = (attempt.get("control_fixed") or {}).get("openpgp_version")
    if not (built_vuln and built_fixed):
        return (f"Hồ sơ ở trạng thái `{dossier['status']}` nên không phép đo nào phụ thuộc vào giá trị "
                f"`fixed` này.")
    _, cve, _, _ = load("CVE-2019-9155")
    bound = next((m["versionEndIncluding"] for m in vulnerable_matches(cve)
                  if any(k in m["criteria"] for k in COMPONENT_KEYS["CVE-2019-9155"])
                  and "versionEndIncluding" in m), None)
    if bound != built_vuln or built_fixed != dossier["fixed"]:
        raise ValueError("the dossier's two builds are no longer the NVD bound and the OSV `fixed` value")
    return (f"Hồ sơ ở trạng thái `{dossier['status']}`: phép đo OpenPGP.js dựng bản {built_vuln} (cận "
            f"`versionEndIncluding {bound}` của NVD) và bản {built_fixed} — chính giá trị `fixed` này — nên "
            f"`fixed` không còn chỉ là con số để ghi. Lần đối chiếu này vẫn không dựng bản nào: nó không kiểm "
            f"lại tuyên bố của OSV bằng cách dựng lại, và các bản {', '.join(between)} trong khoảng trống vẫn "
            f"chưa được đo.")


def osv_block() -> str:
    """The extra pass for the one CVE NVD leaves without a fixed version.

    The OSV record and the npm version list are read from the two raw responses committed next to this log, so
    the block states what the sources say instead of repeating a reading typed by hand.
    """
    dossier = json.loads((DOSSIERS / "CVE-2019-9155.json").read_text())
    osv_raw = (OSV / "GHSA-77jf-fjjf-xcww.json").read_bytes()
    npm_raw = (NPM / "openpgp-packument.json").read_bytes()
    osv, npm = json.loads(osv_raw), json.loads(npm_raw)
    pkg = next(a for a in osv["affected"] if a["package"]["name"] == "openpgp")
    ranges = ", ".join(f"{r['type']} " + " → ".join(f"{k} {v}" for e in r["events"] for k, v in e.items())
                       for r in pkg["ranges"])
    cwe = ", ".join(osv.get("database_specific", {}).get("cwe_ids", [])) or "(không có)"
    versions = sorted((v for v in npm["versions"] if _numeric_4x(v)),
                      key=lambda v: tuple(map(int, v.split("."))))
    between = [v for v in versions if (4, 2, 0) < tuple(map(int, v.split("."))) < (4, 3, 0)]
    span = f"từ {versions[0]} tới {versions[-1]}" if versions else "(không có bản 4.x)"
    note = dossier["provenance"].get("note", "(hồ sơ không có note)")
    sources = "\n".join(wrap(source, indent="    ") for source in dossier["provenance"]["sources"])
    return "\n".join([
        "CVE-2019-9155 — đối chiếu thêm bằng OSV và npm (vì NVD không nêu bản vá):",
        f"  sha256 OSV       : {hashlib.sha256(osv_raw).hexdigest()} ({len(osv_raw)} byte)",
        f"  sha256 npm       : {hashlib.sha256(npm_raw).hexdigest()} ({len(npm_raw)} byte)",
        wrap(f"OSV trả về `{osv['id']}` (alias {', '.join(osv.get('aliases', []))}), summary "
             f"\"{osv.get('summary')}\", published {osv.get('published')}, modified {osv.get('modified')}, "
             f"khoảng {ranges}, CWE {cwe}."),
        wrap(f"npm (packument rút gọn, {len(npm['versions'])} bản) liệt kê {len(versions)} bản 4.x, {span}; "
             f"giữa 4.2.0 và 4.3.0 có {', '.join(between) or '(không có)'}, tức theo OSV chúng vẫn bị ảnh "
             f"hưởng còn theo NVD chúng nằm ngoài cận `versionEndIncluding 4.2.0`."),
        wrap(f"Dossier giữ `affected = {dossier['affected']!r}` (trùng NVD) và `fixed = {dossier['fixed']!r}` "
             f"(giá trị OSV ghi). `provenance.note` của hồ sơ nói rõ hai trường ấy đến từ hai nguồn khác "
             f"nhau và không tự đóng khoảng trống:"),
        wrap(note, indent="    "),
        wrap("và `provenance.sources` của hồ sơ là:"),
        sources,
        wrap(f"URL `https://github.com/advisories/{osv['id']}` trong `provenance.sources` không xuất hiện "
             f"nguyên văn trong phản hồi OSV: nó được dẫn xuất từ trường `id` của chính bản ghi ấy."),
        wrap("Báo cáo (mục 6.1.2 và 6.5) ghi cả hai nguồn và khoảng trống giữa chúng thay vì chọn một cách "
             "âm thầm."),
        wrap(_fixed_dependence(dossier, between)),
    ])


def _cert_text(raw: bytes) -> str:
    """The visible text of the CERT/CC page: tags dropped, entities resolved, whitespace collapsed."""
    text = re.sub(r"<[^>]+>", " ", raw.decode("utf-8", "replace"))
    return re.sub(r"\s+", " ", html.unescape(text))


def _sentence(text: str, needle: str) -> str:
    """The sentence of `text` that carries `needle` — read out of the page, never typed by hand."""
    i = text.index(needle)  # a missing sentence stops the build instead of printing a guess
    start = text.rfind(". ", 0, i) + 2
    end = text.find(". ", i)
    return text[start:len(text) if end == -1 else end + 1].strip()


def cert_block() -> str:
    """The extra pass for the one CVE whose lower bound the NVD record does not carry.

    The CERT/CC page and the repository advisory are read from the two raw responses committed next to this
    log, so the block states what the sources say instead of repeating a reading typed by hand.
    """
    dossier = json.loads((DOSSIERS / "CVE-2026-33895.json").read_text())
    cert_raw = (CERT / "VU-725167.html").read_bytes()
    ghsa_raw = (GHSA / "GHSA-q67f-28xg-22rw.json").read_bytes()
    ghsa = json.loads(ghsa_raw)
    text = _cert_text(cert_raw)
    dates = re.search(r"Original Release Date:\s*([0-9-]+)\s*\|\s*Last Revised:\s*([0-9-]+)", text)
    if not dates:
        raise ValueError("the CERT/CC page does not state its release dates")
    pkg = ghsa["vulnerabilities"][0]
    cwes = ", ".join(c["cwe_id"] for c in ghsa.get("cwes", [])) or "(không có)"
    versions = re.search(r"\*\*Affected versions:\*\*\s*(.+)", ghsa["description"])
    note = dossier["provenance"].get("note", "(hồ sơ không có note)")
    sources = "\n".join(wrap(source, indent="    ") for source in dossier["provenance"]["sources"])
    return "\n".join([
        "CVE-2026-33895 — đối chiếu thêm bằng CERT/CC và advisory của repo (vì NVD không có cận dưới):",
        f"  sha256 CERT/CC   : {hashlib.sha256(cert_raw).hexdigest()} ({len(cert_raw)} byte)",
        f"  sha256 GHSA      : {hashlib.sha256(ghsa_raw).hexdigest()} ({len(ghsa_raw)} byte)",
        wrap(f"CERT/CC VU#725167 (Original Release Date {dates.group(1)}, Last Revised {dates.group(2)}): "
             f"{_sentence(text, '0.7.4 through 1.3.3 for Ed25519')} "
             f"{_sentence(text, 'Both issues were resolved')}"),
        wrap(f"Advisory {ghsa['ghsa_id']} (cve_id {ghsa['cve_id']}, type {ghsa['type']}, severity "
             f"{ghsa['severity']}, published {ghsa['published_at']}, updated {ghsa['updated_at']}) ghi "
             f"gói `{pkg['package']['name']}` ({pkg['package']['ecosystem']}) với "
             f"`vulnerable_version_range` = {pkg['vulnerable_version_range']!r} và `first_patched_version` = "
             f"{pkg['first_patched_version']!r}, CWE {cwes}; phần \"Affected versions\" của mô tả ghi: "
             f"\"{versions.group(1).strip() if versions else '(không có)'}\" — tức advisory không nêu cận dưới "
             f"bằng số."),
        wrap(f"Dossier giữ `affected = {dossier['affected']!r}` và `fixed = {dossier['fixed']!r}`. "
             f"`provenance.note` của hồ sơ nói rõ cận dưới và bản vá đến từ hai nguồn ấy:"),
        wrap(note, indent="    "),
        wrap("và `provenance.sources` của hồ sơ là:"),
        sources,
    ])


def render() -> str:
    """The whole log as text, read from the committed inputs and written by nobody."""
    parts = [HEADER.rstrip("\n"),
             "\n\n".join(block(cve_id) for cve_id in sorted(VERDICTS)),
             osv_block(),
             cert_block(),
             "Bảng tổng hợp CWE (dossier so với NVD):\n" + cwe_table(),
             CORRECTIONS.rstrip("\n"),
             NOT_CHECKED.rstrip("\n")]
    return "\n\n".join(parts) + "\n"


def main() -> None:
    checked = check_verdict_sources()
    text = render()
    OUT.write_text(text, encoding="utf-8")
    over = [(i, len(line)) for i, line in enumerate(text.splitlines(), 1) if len(line) > 120]
    # `len(text)` counts characters, which the Vietnamese diacritics make fewer than the file's bytes; the
    # measured share is printed next to both numbers, so neither is ever called the other.
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text.splitlines())} lines, "
          f"{len(text.encode())} bytes, {len(text)} characters = "
          f"{100 * len(text) / len(text.encode()):.2f} % of the bytes); "
          f"{checked} quoted verdict values checked against the raw responses; "
          f"lines over 120 columns: {over or 'none'}")


if __name__ == "__main__":
    main()
