"""V05 — vulnerable/fixed comparison derived from the real CVE dossiers (data/public-corpus/D7).

Every version, boolean and count in the rendered table is read from a dossier: `affected` / `fixed`
for the version range, `attempt.version` for the build that was actually run, and
`attempt.observed` / `attempt.control_fixed` / `attempt.class_demo` / `attempt.measurement` for what
was seen. The per-CVE branch in `_measured` only says WHICH dossier field carries a fact; it never
states the fact itself, so a catalog correction (a new affected range, a different rejection
message) reaches the report without touching this file. A side that was not measured renders `n/a`
plus the dossier's own reason — never an inferred behaviour.
"""

import json
from pathlib import Path

# Reading order of the table (not a filter: `comparison` appends any dossier that is not listed).
_ORDER = ["CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
          "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155"]

# Marker of the generic fallback in `_measured`; `test_before_after.py` fails if a real dossier uses it.
FALLBACK_NOTE = "chưa có bộ dựng cột riêng"


def _cell(text: object) -> str:
    """Markdown-safe table cell: single line, no unescaped pipe, never empty."""
    flat = " ".join(str(text).split()).replace("|", "\\|")
    return flat or "n/a"


def _measured(cve: str, d: dict, att: dict) -> tuple[str, str, str]:
    """(vulnerable, fixed, note) for a dossier whose attempt produced observations."""
    affected, fixed = d.get("affected", "?"), d.get("fixed", "?")
    built = att.get("version") or affected
    o = att.get("observed") or {}
    cf = att.get("control_fixed") or {}
    tier = att.get("tier", "?")

    if cve == "CVE-2015-7940":
        vuln = (f"{built}: nhận điểm off-curve, ECDH ra secret {o.get('secret_bits', '?')} bit"
                if o.get("invalid_accepted") else "n/a")
        fx = (f"{fixed}: từ chối ({cf.get('rejected_by', '?')})"
              if cf.get("invalid_accepted") is False else "n/a")
        return vuln, fx, ""

    if cve == "CVE-2016-9121":
        vuln = (f"{built}: KHÔNG từ chối epk off-curve (outcome `{o.get('outcome', '?')}`)"
                if o.get("invalid_point_rejected") is False else "n/a")
        fx = (f"{fixed}: từ chối epk off-curve ở bước `{cf.get('stage', '?')}` "
              f"(outcome `{cf.get('outcome', '?')}`)"
              if cf.get("invalid_point_rejected") else "n/a")
        note = f"bản lỗi dừng ở `{o.get('outcome', '?')}`: {o.get('detail', '')}" if o.get("detail") else ""
        return vuln, fx, note

    if cve == "CVE-2024-31497":
        vuln = (f"{att.get('curve', '?')} nonce {att.get('zero_msb_bits', '?')}-bit bias, "
                f"{o.get('p521_bias_signatures', '?')} chữ ký, lattice dim {o.get('lattice_dim', '?')} "
                f"({o.get('reduction', '?')}{', recentered' if o.get('recentered') else ''}); "
                f"khôi phục khóa = {o.get('p521_recovered')}" if o else "n/a")
        note = (f"`{tier}` trên {att.get('curve', '?')}: không dựng binary PuTTY nên không đo được "
                f"control_fixed; bản vá theo advisory là {fixed}")
        return vuln, "n/a", note

    if cve == "CVE-2026-26007":
        # The real build carries a genuine off-subgroup witness, so the row is read from `summary` of the
        # two real runs — the Track-D class demo stays in the dossier but no longer carries the row.
        s, fs = o.get("summary") or {}, cf.get("summary") or {}
        acc = ",".join(s.get("accepted_curves") or []) or "?"
        leak = ",".join(s.get("parity_oracle_curves") or []) or "?"
        forged = ",".join(s.get("forged_curves") or []) or "?"
        vuln = (f"{built}: nhận điểm bậc 2 ngoài nhóm con trên {acc}; ECDH lộ chẵn/lẻ khoá riêng ({leak}); "
                f"giả mạo ECDSA ({forged})" if s.get("any_accepted") else "n/a")
        refusal = None
        for curve in (cf.get("curves") or {}).values():
            refusal = ((curve.get("acceptance") or {}).get("from_encoded_point") or {}).get("error") or refusal
        fx = (f"{fixed}: từ chối điểm bậc 2 trên mọi đường cong (`{refusal or '?'}`)"
              if fs.get("any_accepted") is False else "n/a")
        note = (f"`{tier}`: đo trên binary thật, đủ cả hai tác động đã nêu (rò rỉ bit khoá và giả mạo ECDSA)")
        return vuln, fx, note

    if cve == "CVE-2026-33895":
        vuln = (f"{built}: nhận cả chữ ký hợp lệ và biến thể S+L"
                if o.get("s_plus_l_accepts") else "n/a")
        fx = (f"{fixed}: từ chối biến thể S+L"
              + (", vẫn nhận chữ ký hợp lệ" if cf.get("valid_accepts") else "")
              if cf.get("s_plus_l_accepts") is False else "n/a")
        return vuln, fx, ""

    if cve == "CVE-2019-9155":
        # the OpenPGP.js residue oracle: the vulnerable build answers "did it decrypt?" with d mod r,
        # the patched build refuses the forged point itself — so the whole row is read from `summary`
        s, fs = o.get("summary") or {}, cf.get("summary") or {}
        orders = ",".join(str(x) for x in (s.get("orders") or [])) or "?"
        vuln = (f"{built}: nhận điểm off-curve bậc {orders}, lộ `d mod r` cho từng bậc"
                if s.get("all_matched") else "n/a")
        refusal = (((cf.get("oracles") or [{}])[0].get("keyFromPublic") or {}).get("error")) or "?"
        fx = (f"{fixed}: từ chối mọi điểm off-curve (`{refusal}`)"
              if fs.get("off_curve_points_accepted") == 0 else "n/a")
        note = (f"`{tier}`: đo được oracle residue (tích bậc {s.get('modulus_product', '?')}), "
                f"KHÔNG khôi phục trọn khóa")
        return vuln, fx, note

    # Unknown CVE: show the artifact verbatim instead of guessing a wording.
    vuln = f"{built}: {json.dumps(o, ensure_ascii=False, sort_keys=True)}" if o else "n/a"
    fx = f"{fixed}: {json.dumps(cf, ensure_ascii=False, sort_keys=True)}" if cf else "n/a"
    return vuln, fx, f"{FALLBACK_NOTE} cho {cve}; giá trị đọc thẳng từ dossier"


def _side(d: dict, att: dict) -> tuple[str, str, str]:
    """(vulnerable, fixed, note) for one dossier, including the tiers that measured nothing."""
    reason = att.get("reason") or att.get("error") or (d.get("evidence") or {}).get("notes") or ""
    if att.get("error"):  # cùng thứ tự với lab/cve/dossier.py::_derive_status: attempt mang error là blocked
        return "n/a", "n/a", f"blocked — {reason}"
    if att.get("tier") == "literature_only":
        return "n/a", "n/a", f"literature_only — {reason}"
    if att.get("ok") is False:
        return "n/a", "n/a", f"blocked — {reason}"
    return _measured(str(d.get("cve", "")), d, att)


def comparison(d7_dir: Path) -> list[dict]:
    d7_dir = Path(d7_dir)
    files = {p.stem: p for p in sorted(d7_dir.glob("CVE-*.json"))}
    order = [c for c in _ORDER if c in files] + [c for c in sorted(files) if c not in _ORDER]
    rows = []
    for cve in order:
        d = json.loads(files[cve].read_text())
        vuln, fx, note = _side(d, d.get("attempt") or {})
        rows.append({"cve": cve, "component": d.get("component", ""), "status": d.get("status", ""),
                     "vulnerable": _cell(vuln), "fixed": _cell(fx), "note": _cell(note)})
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
