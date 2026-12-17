"""The control ↔ enforcement-point table in docs/report/security-architecture.md is data (lab/reporting/control_map.py).

(1) every cited token still exists in its file, (2) the fault profiles disable exactly the control the map says,
(3) the markdown between the markers equals render_markdown() — the document cannot drift from the code.
"""

from __future__ import annotations

from lab.common.faults import load_profile
from lab.reporting import control_map as cm

IDS = ["SEC-C01", "SEC-N01", "SEC-F01", "SEC-V01", "SEC-L01", "SEC-E01", "SEC-S01"]
NEVER = {"SEC-L01", "SEC-E01", "SEC-S01"}


def _citations():
    for c in cm.CONTROL_MAP:
        for area in cm.AREAS:
            for _text, path, token in c[area]:
                if path:
                    yield path, token
    for _text, path, token in cm.CROSS_CHECK:
        yield path, token


def test_every_citation_resolves():
    missing = [(p, t) for p, t in _citations() if t not in (cm.ROOT / p).read_text(encoding="utf-8")]
    assert missing == []
    # every row says something for every area (an explicit "—" when the area does not enforce it)
    assert all(c[a] for c in cm.CONTROL_MAP for a in cm.AREAS)
    assert [c["id"] for c in cm.CONTROL_MAP] == IDS
    assert {c["id"] for c in cm.CONTROL_MAP if c["profile"] == cm.NEVER} == NEVER


def test_profiles_disable_exactly_the_control_the_map_says():
    expected = {c["profile"]: c["id"] for c in cm.CONTROL_MAP if c["profile"] != cm.NEVER}
    seen = {
        name: load_profile(name).disabled_controls
        for name in ("standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy")
    }
    assert {p: list(c) for p, c in seen.items() if c} == {p: [cid] for p, cid in expected.items()}
    assert seen["standard"] == () and seen["fixed"] == ()
    assert not NEVER & {cid for c in seen.values() for cid in c}


def test_doc_table_equals_data():
    assert cm.doc_section() == cm.render_markdown()


def test_render_is_a_complete_markdown_table():
    lines = cm.render_markdown().splitlines()
    n_cols = 2 + len(cm.AREAS)
    assert lines[0].startswith("| Control · kiểm soát gì | Profile tắt |")
    assert lines[1] == "|" + "---|" * n_cols
    rows = [ln for ln in lines if ln.startswith("| **SEC-")]
    assert len(rows) == len(IDS)
    assert all(ln.count(" | ") == n_cols - 1 for ln in rows)
