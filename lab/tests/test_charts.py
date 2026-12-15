"""Chart pipeline: every chart writes a real PNG from artifact-shaped data."""

import json

from lab.reporting.charts import (
    chart_baseline_scaling, chart_corpus_coverage, chart_cve_status,
    chart_track_d_queries, chart_track_e_sweep, write_charts,
)
from lab.reporting.dashboard import build_dashboard


def _png(path):
    assert path.exists() and path.stat().st_size > 500
    assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    return path


def test_baseline_chart(tmp_path):
    d2 = {"summary": [
        {"algorithm": "bsgs", "n_bits": 16, "median_operations": 300},
        {"algorithm": "bsgs", "n_bits": 20, "median_operations": 1200},
        {"algorithm": "rho", "n_bits": 16, "median_operations": 700},
        {"algorithm": "rho", "n_bits": 20, "median_operations": 2500},
    ]}
    _png(chart_baseline_scaling(d2, tmp_path / "b.png"))


def test_cve_and_corpus_charts(tmp_path):
    _png(chart_cve_status({"reproduced": 2, "partially_reproduced": 3, "literature_only": 1}, tmp_path / "c.png"))
    reg = {"entries": [{"id": "D1", "artifacts": [1, 2]}, {"id": "D2", "artifacts": []}]}
    _png(chart_corpus_coverage(reg, tmp_path / "r.png"))


def test_track_e_and_d_charts(tmp_path):
    rows = [{"config": {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 8, "count": 4},
             "success_rate": 0.25, "ci_low": 0.05, "ci_high": 0.6},
            {"config": {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 8, "count": 6},
             "success_rate": 1.0, "ci_low": 0.7, "ci_high": 1.0}]
    _png(chart_track_e_sweep(rows, tmp_path / "e.png"))
    _png(chart_track_d_queries({"D_missing_validation": {"oracle_queries": 100}, "fixed": {"oracle_queries": 0}}, tmp_path / "d.png"))


def test_dashboard_embeds_figures(tmp_path):
    fig = tmp_path / "figures"; fig.mkdir()
    (fig / "cve-status.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 600)
    html = build_dashboard(tmp_path / "runs", fig)
    assert "<img" in html and "figures/cve-status.png" in html


def _sweep_row(count: int) -> dict:
    return {"config": {"model": "msb_zero", "curve": "toy32", "zero_msb_bits": 8, "count": count}, "trials": 10,
            "successes": 9, "success_rate": 0.9, "ci_low": 0.6, "ci_high": 0.98, "failures_kept": True}


def test_loop_output_named_sweep_json_is_not_mistaken_for_the_e05_sweep(tmp_path):
    """`make cycle TRACK=E` writes runs/track-e/<ts>/sweep.json (one row per seed, no `config`). The
    success-vs-N chart used to read the newest file with that name and crash on `r["config"]`."""
    from lab.reporting.charts import is_e05_sweep, write_charts

    import shutil

    from lab.common.environment import REPO_ROOT

    # write_charts reads the corpus from <root>/data: give the temp root a copy of the real one
    shutil.copytree(REPO_ROOT / "data" / "public-corpus", tmp_path / "data" / "public-corpus")
    runs = tmp_path / "runs"
    (runs / "track-e" / "20260101T000000Z").mkdir(parents=True)
    (runs / "track-e" / "20260101T000000Z" / "sweep.json").write_text(json.dumps(
        {"rows": [{"seed": 1, "solver_claimed": True, "verified": True}], "recovered": 1, "trials": 1}))
    out = write_charts(tmp_path, doc_dir=tmp_path / "figs", dash_dir=tmp_path / "dash")
    assert is_e05_sweep({"rows": [{"seed": 1}]}) is False
    assert not (tmp_path / "figs" / "track-e-success-vs-n.png").exists(), "no E05 sweep → no chart, no crash"

    (runs / "track-e" / "20260102T000000Z").mkdir()
    (runs / "track-e" / "20260102T000000Z" / "sweep.json").write_text(json.dumps({"rows": [_sweep_row(6)]}))
    assert is_e05_sweep({"rows": [_sweep_row(6)]}) is True
    write_charts(tmp_path, doc_dir=tmp_path / "figs", dash_dir=tmp_path / "dash")
    assert (tmp_path / "figs" / "track-e-success-vs-n.png").exists()


def test_success_vs_n_chart_written(tmp_path):
    from lab.reporting.charts import chart_success_vs_n

    rows = [{"N": n, "trials": 5, "recovered": k, "rate": k / 5, "ci_low": 0.0, "ci_high": 1.0}
            for n, k in [(56, 0), (60, 2), (64, 5)]]
    _png(chart_success_vs_n(rows, tmp_path / "track-e-success-vs-n.png"))


def test_success_vs_q_chart_written(tmp_path):
    from lab.reporting.charts import chart_success_vs_q

    rows = [{"Q": q, "trials": 5, "recovered": k, "rate": k / 5, "ci_low": 0.0, "ci_high": 1.0}
            for q, k in [(50, 0), (5000, 5)]]
    _png(chart_success_vs_q(rows, tmp_path / "track-d-success-vs-q.png"))
