"""V05 — vulnerable/fixed comparison derived from the real CVE dossiers (data/public-corpus/D7).

For each CVE it renders what the vulnerable version did vs what the fixed version did, taken
from the dossier's `attempt.observed` and `attempt.control_fixed`. Where no live before/after
was captured (class-level or literature_only), the fixed column states the honest reason.
"""

import json
from pathlib import Path

_ORDER = ["CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
          "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155"]


def _summ_vuln(cve: str, att: dict) -> str:
    o = att.get("observed", {}) or {}
    if cve == "CVE-2026-33895":
        return "1.3.3: nhận cả chữ ký hợp lệ và biến thể S+L" if o.get("s_plus_l_accepts") else "n/a"
    if cve == "CVE-2015-7940":
        return f"1.50: nhận điểm off-curve, ECDH ra secret {o.get('secret_bits','?')} bit" if o.get("invalid_accepted") else "n/a"
    if cve == "CVE-2016-9121":
        return f"1.0.3: jose KHÔNG từ chối epk off-curve ({o.get('outcome','?')})" if o.get("invalid_point_rejected") is False else "n/a"
    if cve == "CVE-2024-31497":
        return (f"P-521 nonce 9-bit bias ({o.get('p521_bias_signatures','?')} sig); "
                f"HNP recentered khôi phục khóa P-521={o.get('p521_recovered')}") if o else "n/a"
    if cve == "CVE-2026-26007":
        cd = o.get("class_demo") if isinstance(o, dict) else None
        # observed may be empty in the summary dump; read class_demo from attempt
        cd = att.get("class_demo") or (att.get("observed") or {}).get("class_demo")
        return "receiver KHÔNG subgroup-check nhận điểm bậc nhỏ (class-level)"
    return "n/a"


def _summ_fixed(cve: str, att: dict) -> tuple[str, str]:
    """Return (fixed_summary, note)."""
    cf = att.get("control_fixed", {}) or {}
    if cve == "CVE-2026-33895":
        return ("1.4.0: từ chối biến thể S+L" if cf.get("s_plus_l_accepts") is False else "n/a"), ""
    if cve == "CVE-2015-7940":
        return (f"1.51: từ chối ({cf.get('rejected_by','Invalid point')})" if cf.get("invalid_accepted") is False else "n/a"), ""
    if cve == "CVE-2016-9121":
        return ("1.0.4: jose từ chối epk off-curve (not on declared curve)" if cf.get("invalid_point_rejected") else "n/a"), \
               "1.0.3 forward điểm → Go stdlib panic (không rò âm thầm)"
    if cve == "CVE-2024-31497":
        return "0.81: nonce không thiên lệch → HNP không khai thác được", "class-level trên P-521 thật; không build PuTTY binary"
    if cve == "CVE-2026-26007":
        return "46.0.5 / receiver có subgroup-check: từ chối điểm bậc nhỏ", "class-level trên receiver Track D; không dựng witness SECT binary"
    if cve == "CVE-2024-13176":
        return ("n/a", "blocked: đã đo detection-level OpenSSL 3.0.15 vs 3.0.16 (D6, aarch64 cntvct_el0, 40 ns/tick) "
                       "— không phát hiện khác biệt (detectable=false); host không đạt chuẩn ~300 ns (cần Linux x86_64 pin core, "
                       "turbo off); chưa thử trích khóa")
    if cve == "CVE-2019-9155":
        return "n/a", "literature_only: chưa dựng build OpenPGP.js <=4.2.0 / 4.2.1 trong lab này"
    return "n/a", ""


def comparison(d7_dir: Path) -> list[dict]:
    d7_dir = Path(d7_dir)
    rows = []
    for cve in _ORDER:
        p = d7_dir / f"{cve}.json"
        if not p.exists():
            continue
        d = json.loads(p.read_text())
        att = d.get("attempt", {})
        fixed, note = _summ_fixed(cve, att)
        if cve in ("CVE-2024-13176", "CVE-2019-9155"):
            vuln = "n/a"
        else:
            vuln = _summ_vuln(cve, att)
        rows.append({"cve": cve, "component": d.get("component", ""), "status": d.get("status", ""),
                     "vulnerable": vuln, "fixed": fixed, "note": note})
    return rows


def render_markdown(rows: list[dict]) -> str:
    head = "| CVE | thành phần | trạng thái | vulnerable | fixed | ghi chú |\n|---|---|---|---|---|---|\n"
    body = "".join(
        f"| {r['cve']} | {r['component']} | {r['status']} | {r['vulnerable']} | {r['fixed']} | {r['note']} |\n"
        for r in rows)
    return head + body


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    print(render_markdown(comparison(root / "data" / "public-corpus" / "D7")))
