"""Track E — thí nghiệm ablation (khử biến): hình dạng tệp kết quả + tái lập cấu hình rẻ.

Các test ở đây chỉ đọc `docs/experiments/data/track-e-ablation-2026-12-20.json` (tệp kết quả đã commit) và
chạy lại cấu hình rẻ trong bộ nhớ. Không test nào đọc hay ghi `runs/`, `evidence/` hay `data/public-corpus/`;
đường cong đi qua `lab.common.curves.load_d1()` như mọi module Track E khác.
"""

import json

from lab.common.environment import REPO_ROOT
from lab.track_e import ablation

DATA = REPO_ROOT / "docs" / "experiments" / "data" / "track-e-ablation-2026-12-20.json"


def _doc() -> dict:
    return json.loads(DATA.read_text(encoding="utf-8"))


def test_result_file_exists_with_required_top_level_keys():
    assert DATA.is_file(), f"thiếu tệp kết quả {DATA}"
    doc = _doc()
    for key in ("generated_by", "run_at", "curve", "leak_model", "parameters", "seeds", "variants", "note"):
        assert key in doc, f"thiếu khoá {key}"
    assert doc["generated_by"] == "python -m lab.track_e.ablation"
    assert len(doc["seeds"]) >= 10, "mỗi biến thể phải chạy ít nhất 10 seed"


def test_has_full_baseline_and_at_least_four_ablations():
    doc = _doc()
    ids = [v["id"] for v in doc["variants"]]
    assert ids[0] == "full"
    assert len(set(ids)) == len(ids), "id của biến thể phải là duy nhất"
    removed = [v for v in doc["variants"] if v["id"] != "full"]
    assert len(removed) >= 4, "cần ít nhất 4 biến thể gỡ một thành phần"
    for v in doc["variants"]:
        assert isinstance(v["removed_component"], str) and v["removed_component"].strip()


def test_every_variant_reports_rate_and_wilson_interval():
    doc = _doc()
    for v in doc["variants"]:
        for key in ("trials", "successes", "success_rate", "ci_low", "ci_high"):
            assert key in v, f"biến thể {v['id']} thiếu {key}"
        assert v["trials"] == len(doc["seeds"])
        assert v["success_rate"] == v["successes"] / v["trials"], f"{v['id']}: success_rate lệch successes/trials"
        assert v["ci_low"] <= v["success_rate"] <= v["ci_high"], f"{v['id']}: CI không chứa success_rate"


def test_every_trial_is_kept_including_failures():
    doc = _doc()
    for v in doc["variants"]:
        assert v["failures_kept"] is True
        assert len(v["rows"]) == v["trials"]
        assert sum(r["verified"] for r in v["rows"]) == v["successes"]
        assert [r["seed"] for r in v["rows"]] == doc["seeds"]
        assert v["seconds"] > 0.0, f"{v['id']}: thời gian phải là số đo thật"


def test_note_states_the_data_is_synthetic():
    note = _doc()["note"]
    assert "tổng hợp" in note and "CVE" in note


def test_ablation_table_renders_from_the_file_without_placeholders():
    table = ablation.ablation_table()
    assert "{{" not in table and "}}" not in table
    doc = _doc()
    for v in doc["variants"]:
        assert f"| `{v['id']}` |" in table
        assert f"| {v['trials']} | {v['successes']} |" in table


def test_cheap_configuration_reproduces_the_recorded_expectation():
    """Chạy thật cấu hình rẻ (toy32, 3 seed) và so với `expected` đã ghi trong tệp kết quả."""
    recorded = _doc()["cheap_reference"]
    fresh = ablation.run_config(ablation.CHEAP_CONFIG)
    assert fresh["curve"] == recorded["curve"] == "toy32"
    assert fresh["seeds"] == recorded["seeds"]
    got = {v["id"]: v["successes"] for v in fresh["variants"]}
    assert got == recorded["expected"]
