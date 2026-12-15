"""V05 — vulnerable/fixed comparison derived from the real CVE dossiers."""

from pathlib import Path

from lab.reporting.before_after import comparison, render_markdown

D7 = Path(__file__).resolve().parents[2] / "data" / "public-corpus" / "D7"


def test_comparison_seven_rows():
    rows = comparison(D7)
    assert len(rows) == 7
    assert {r["cve"] for r in rows} == {
        "CVE-2015-7940", "CVE-2016-9121", "CVE-2024-31497",
        "CVE-2024-13176", "CVE-2026-26007", "CVE-2026-33895", "CVE-2019-9155"}


def test_comparison_before_after_for_real_builds():
    by = {r["cve"]: r for r in comparison(D7)}
    for cve in ("CVE-2015-7940", "CVE-2016-9121", "CVE-2026-33895"):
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
