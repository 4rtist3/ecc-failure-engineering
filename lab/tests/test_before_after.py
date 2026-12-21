"""V05 — vulnerable/fixed comparison derived from the real CVE dossiers."""

from pathlib import Path

import json
import re

from lab.reporting.before_after import FALLBACK_NOTE, comparison, render_markdown

D7 = Path(__file__).resolve().parents[2] / "data" / "public-corpus" / "D7"


def test_comparison_seven_rows():
    rows = comparison(D7)
    assert len(rows) == 7
    assert {r["cve"] for r in rows} == {
        "CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
        "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155"}


def test_comparison_before_after_for_real_builds():
    by = {r["cve"]: r for r in comparison(D7)}
    for cve in ("CVE-2015-7940", "CVE-2016-9121", "CVE-2026-33895", "CVE-2019-9155", "CVE-2026-26007"):
        r = by[cve]
        assert r["vulnerable"] and r["fixed"]
        assert r["vulnerable"] != r["fixed"]


def test_comparison_marks_na_for_literature():
    by = {r["cve"]: r for r in comparison(D7)}
    r = by["CVE-2024-13176"]
    assert r["vulnerable"] == "n/a" or "n/a" in r["vulnerable"].lower()
    assert "host" in (r["note"] + r["fixed"]).lower()


def test_render_markdown():
    md = render_markdown(comparison(D7))
    assert "CVE-2015-7940" in md and "|" in md


_VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?[a-z]*")


def test_every_dossier_has_a_column_builder():
    """A new CVE must get a real column, not the verbatim fallback."""
    assert not [r["cve"] for r in comparison(D7) if FALLBACK_NOTE in r["note"]]


def test_versions_in_the_table_come_from_the_dossiers():
    """The old table hard-coded `1.50`, `1.51`, `1.0.3`, …; every version must now be readable in the dossier."""
    for row in comparison(D7):
        d = json.loads((D7 / f"{row['cve']}.json").read_text())
        att = d.get("attempt") or {}
        columns = " ".join(str(d.get(k, "")) for k in ("affected", "fixed")) + " " + str(att.get("version", ""))
        # a note may quote the dossier's own free text (reason / evidence notes) verbatim
        notes = columns + " " + str(att.get("reason", "")) + " " + str((d.get("evidence") or {}).get("notes", ""))
        for cell, allowed in ((row["vulnerable"], columns), (row["fixed"], columns), (row["note"], notes)):
            for token in _VERSION.findall(cell):
                assert token in allowed, (row["cve"], token, cell)


def test_cells_are_markdown_safe():
    for row in comparison(D7):
        for key in ("vulnerable", "fixed", "note"):
            assert "\n" not in row[key] and not row[key].endswith("|")
            assert row[key], (row["cve"], key)
