"""Track F — held-out FP/FN: ngưỡng học trên nửa train, mọi tỉ lệ chấm trên nửa holdout (mục 1.b)."""

import statistics

from lab.track_f.analysis import analyze
from lab.track_f.holdout import _valid_rows, heldout_report, split_rows
from lab.track_f.threshold import unlabeled_threshold


def _traces(bits: str, ns_for_bit) -> list[dict]:
    return [{"trace_id": i, "bit": int(b), "ns": ns_for_bit(int(b), i), "error": False}
            for i, b in enumerate(bits)]


def _leaky(bits: str) -> list[dict]:
    return _traces(bits, lambda b, i: 2000.0 if b else 1000.0)  # bit 1 is the slow class


def _null(bits: str) -> list[dict]:
    return _traces(bits, lambda b, i: 1000.0)  # no class signal at all


def test_split_is_temporal_and_the_halves_are_disjoint():
    bits = "01100101" * 5
    rows = _valid_rows(_leaky(bits))
    train, holdout = split_rows(rows)
    assert [i for i, _ in train] == list(range(len(rows) // 2))
    assert [i for i, _ in holdout] == list(range(len(rows) // 2, len(rows)))
    assert not ({i for i, _ in train} & {i for i, _ in holdout})
    assert len(train) + len(holdout) == len(rows)


def test_holdout_labels_never_reach_the_threshold():
    """Flipping every holdout label must leave the threshold bit-identical (both modes)."""
    bits = "01101001" * 10
    traces = _leaky(bits)
    half = len(bits) // 2
    flipped = bits[:half] + "".join("1" if b == "0" else "0" for b in bits[half:])
    for mode in ("unlabeled", "labeled_train"):
        a = heldout_report(traces, bits, mode=mode)
        b = heldout_report(traces, flipped, mode=mode)
        assert a["threshold_ns"] == b["threshold_ns"], mode
        assert a["direction"] == b["direction"], mode
        assert a["holdout_labels_used_for_threshold"] is False
        assert a["accuracy"] != b["accuracy"], mode  # only the score may move


def test_separable_signal_scores_zero_fp_and_fn_on_the_holdout():
    bits = "01" * 60
    rep = heldout_report(_leaky(bits), bits, mode="unlabeled")
    assert rep["evaluated"] is True
    assert rep["false_positive_rate"] == 0.0 and rep["false_negative_rate"] == 0.0
    assert rep["accuracy"] == 1.0 and rep["validated_at_threshold"] is True
    assert rep["n_train"] == rep["n_holdout"] == 60
    assert rep["threshold_ns"] == 1500.0  # midpoint of the two train clusters


def test_null_signal_is_not_validated_and_keeps_its_rates():
    bits = "01" * 60
    rep = heldout_report(_null(bits), bits, mode="unlabeled")
    assert rep["evaluated"] is True
    assert rep["accuracy"] == 0.5  # every trace predicts bit 1; the holdout is balanced
    assert rep["validated_at_threshold"] is False
    assert rep["false_positive_rate"] == 1.0 and rep["false_negative_rate"] == 0.0


def test_error_traces_are_excluded_from_both_halves():
    bits = "01" * 30
    traces = _leaky(bits)
    for i in (0, 5, 17, 41):
        traces[i]["error"] = True
    rep = heldout_report(traces, bits, mode="unlabeled")
    assert rep["n_train"] + rep["n_holdout"] == len(bits) - 4


def test_too_few_traces_reports_nulls_instead_of_inventing_rates():
    rep = heldout_report(_leaky("010"), "010")
    assert rep["evaluated"] is False
    assert rep["accuracy"] is None and rep["false_positive_rate"] is None
    assert rep["threshold_ns"] is None and rep["reason"]


def test_labeled_train_mode_only_uses_train_labels():
    bits = "0011" * 15
    rep = heldout_report(_leaky(bits), bits, mode="labeled_train")
    assert rep["threshold_mode"] == "labeled_train"
    assert rep["threshold_ns"] == 1500.0
    tail = bits[len(bits) // 2:]  # the held-out half of the run
    assert rep["holdout_class_counts"] == {"0": tail.count("0"), "1": tail.count("1")}


def test_analysis_exposes_the_held_out_report_and_keeps_the_old_fp_fn_keys():
    bits = "01" * 60
    a = analyze(_leaky(bits))
    assert {"threshold_ns", "false_positive_rate", "false_negative_rate"} <= set(a["fp_fn"])
    assert a["fp_fn"]["holdout_labels_used_for_threshold"] is False
    assert a["fp_fn"]["n_train"] + a["fp_fn"]["n_holdout"] == len(bits)
    assert a["holdout"]["threshold_mode"] == "unlabeled"
    assert a["holdout"]["accuracy"] == 1.0


def test_fp_fn_says_whether_anything_was_scored_and_why_not():
    """A rate computed over nothing must not read like a result: `fp_fn` carries `evaluated`/`reason`."""
    scored = analyze(_leaky("01" * 60))["fp_fn"]
    assert scored["evaluated"] is True and scored["reason"] is None
    empty = analyze(_leaky("010"))["fp_fn"]  # 3 usable traces: nothing can be scored
    assert empty["evaluated"] is False and empty["reason"]
    assert empty["accuracy"] is None and empty["false_positive_rate"] is None


def test_unlabeled_threshold_belongs_to_the_final_partition():
    """The returned threshold must be the midpoint of the clusters the loop ENDS on; with `iters=1` the
    loop stops one update early, and the stale value (5.5) is the midpoint of the previous split."""
    values = [0.0, 1.0, 2.0, 3.0, 10.0, 11.0]
    thr = unlabeled_threshold(values, iters=1)
    lo = [v for v in values if v < thr]
    hi = [v for v in values if v >= thr]
    assert (lo, hi) == ([0.0, 1.0, 2.0, 3.0], [10.0, 11.0])
    assert thr == (statistics.median(lo) + statistics.median(hi)) / 2 == 6.0
    assert unlabeled_threshold(values) == 6.0  # a converged run keeps the value it always had
