"""The Option-2 diagrams (docs/report/figures) must regenerate cleanly: every text stays inside its card."""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")

from lab.reporting import architecture  # noqa: E402


def test_architecture_figures_render_without_overflow(tmp_path):
    architecture.OVERFLOW.clear()
    written = architecture.write_architecture_figures(tmp_path)
    assert [p.name for p in written] == [
        "architecture-zones.png",
        "architecture-zones.svg",
        "transaction-flow.png",
        "transaction-flow.svg",
    ]
    assert all(p.stat().st_size > 10_000 for p in written)
    assert architecture.OVERFLOW == [], "\n".join(architecture.OVERFLOW)


def test_architecture_figure_shows_five_zones():
    labels = architecture.ZONE_LABELS
    assert [k for k in labels] == ["Z1", "Z2", "Z3", "Z4", "Z5"]
    architecture.OVERFLOW.clear()
    svg_dir = __import__("tempfile").mkdtemp()
    from pathlib import Path
    paths = architecture.draw_architecture(Path(svg_dir))
    svg = next(p for p in paths if p.suffix == ".svg").read_text()
    for key in labels:
        assert f"{key} " in svg
    for token in ("JWT", "SEC-V01", "SEC-F01", "G_weak_policy", "lab-switch"):
        assert token in svg, token
    assert "vulnerable" not in svg.replace("F_vulnerable_build", "")
