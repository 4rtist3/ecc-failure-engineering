"""Hình “mô hình tổng quát” (docs/report/figures/model-overview.*) phải khớp với những tệp nó vẽ.

Không con số nào trên hình được gõ tay: ma trận bước × track đến từ `ontology/system.yaml`, thẻ track đến từ
`lab/work_factor.py` + `deploy/profiles/*.yaml`, số đếm đến từ `evidence/run-index.json`, registry corpus và
`D7/summary.json`. Các nhãn viết tay (nghĩa tiếng Việt của bước, vòng lặp bằng chứng) mang trích dẫn
`(file, token)` mà test này grep, nên hình không thể sống lâu hơn mã nó mô tả.
"""

from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")

from lab.common.faults import PROFILES  # noqa: E402
from lab.reporting import model_overview as mo  # noqa: E402
from lab.work_factor import track_table  # noqa: E402


def test_the_matrix_is_the_ontology_backbone():
    model = mo.load_model()
    steps = model["steps"]
    assert len(steps) == 9
    assert set(mo.STEP_VI) == set(steps)  # mọi bước đều có nghĩa tiếng Việt, không thừa bước lạ
    for t in mo.TRACKS:
        assert len(model["tracks"][t]["chain"]) == len(steps)


def test_every_track_card_is_derived_from_the_profile_and_the_model():
    model = mo.load_model()
    rows = {r["track"]: r for r in track_table()}
    for t in mo.TRACKS:
        info = model["tracks"][t]
        assert info["profile"] in PROFILES
        assert info["control"].startswith("SEC-")
        # profile thật sự tắt đúng control mà ontology nói, và có ít nhất một tham số đổi so với fixed
        assert info["changed"], (t, info["profile"])
        assert info["limiting"] in model["components"]
        assert isinstance(info["bits"], float) and info["unit"]
        assert info["measured"] == rows[t]["measured"]


def test_every_track_maps_to_exactly_one_fault_profile():
    """`load_model()` picks the profile of a track with `next(...)`: if the ontology ever grew a second
    profile for one track, the figure would silently keep the first and the card would still look right."""
    import yaml

    onto = yaml.safe_load(mo.ONTOLOGY.read_text(encoding="utf-8"))
    controls = {c["id"]: c for c in onto["controls"]}
    pairs = [(p["id"], controls[cid]["track"]) for p in onto["profiles"] for cid in p["disables"]]
    tracks = [t for _profile, t in pairs]
    assert sorted(tracks) == sorted(mo.TRACKS), pairs
    model = mo.load_model()
    for profile, track in pairs:
        assert model["tracks"][track]["profile"] == profile


def test_w_eff_components_come_from_the_model_not_from_the_figure():
    rows = {r["track"]: r for r in track_table()}
    model = mo.load_model()
    assert model["components"] == sorted({r["limiting_component"] for r in track_table()})
    for t in mo.TRACKS:
        assert model["tracks"][t]["limiting"] == rows[t]["limiting_component"]
        assert model["tracks"][t]["bits"] == rows[t]["W_eff_bits"]


def test_every_hand_written_loop_label_is_cited():
    missing = [(f, tok) for _label, f, tok in mo.LOOP if tok not in (mo.ROOT / f).read_text(encoding="utf-8")]
    assert missing == []
    assert len(mo.LOOP) == 6


def test_evidence_counts_are_read_from_the_committed_artifacts():
    model = mo.load_model()
    ev = model["evidence"]
    runs = json.loads(mo.RUN_INDEX.read_text(encoding="utf-8"))["runs"]
    registry = json.loads(mo.REGISTRY.read_text(encoding="utf-8"))["entries"]
    assert ev["runs"] == len(runs)
    assert ev["corpus"] == len(registry) == 8
    ids = [int(e["id"][1:]) for e in registry]
    assert ev["corpus_range"] == f"D{min(ids)}–D{max(ids)}"  # the range is derived, not typed on the figure
    assert ev["d7"] == mo.D7_SUMMARY.parent.name == "D7"
    assert ev["artifacts"] == sum(len(e["artifacts"]) for e in registry)
    assert ev["cycles"] == sum(1 for r in runs if r["profile"] == "cycle")
    assert sum(ev["runs_by_track"].values()) == len(runs)
    assert sum(ev["cve_counts"].values()) == ev["cves"]


def test_figure_renders_without_overflow(tmp_path):
    mo.OVERFLOW.clear()
    written = mo.draw_model_overview(tmp_path)
    assert [p.name for p in written] == ["model-overview.png", "model-overview.svg"]
    assert all(p.stat().st_size > 10_000 for p in written)
    assert mo.OVERFLOW == [], "\n".join(mo.OVERFLOW)


def test_svg_carries_every_track_step_and_component(tmp_path):
    model = mo.load_model()
    svg = next(p for p in mo.draw_model_overview(tmp_path) if p.suffix == ".svg").read_text(encoding="utf-8")
    for t in mo.TRACKS:
        assert f"{t} · " in svg
    for step in model["steps"]:
        assert step in svg
    for comp in model["components"]:
        assert comp in svg
    assert "W_eff" in svg
    assert model["evidence"]["corpus_range"] in svg
