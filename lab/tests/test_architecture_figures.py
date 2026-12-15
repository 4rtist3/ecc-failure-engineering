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
