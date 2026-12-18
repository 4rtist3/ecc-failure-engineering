"""Track F: held-out FP/FN evaluation (mục 1.b của docs/report/independent-review.md).

The threshold is fitted on the TRAIN half and every reported rate is measured on the HELD-OUT half,
so FP / FN / accuracy are out-of-sample. Two threshold modes:

* ``unlabeled`` — the attacker's own threshold: a 1-D two-cluster split of the TRAIN timings
  (`threshold.unlabeled_threshold`, the same fitter the translator's HNP gate uses) with the
  direction fixed a priori by the leak hypothesis (slower trace => bit 1). No label at all, not even
  a train label, ever reaches the fitter.
* ``labeled_train`` — the midpoint of the two class medians of the TRAIN half (train labels only).

The split is temporal (collection order): the first half of the run trains, the second half is
scored, so a slow drift of the machine cannot leak the answer into the threshold. The holdout labels
are passed to the scorer only — never to the fitter — and the returned report says so explicitly
(``holdout_labels_used_for_threshold: false``).
"""

import statistics

from lab.common.stats import wilson_interval
from lab.track_f.threshold import VALIDATION_THRESHOLD, unlabeled_threshold

SPLIT = "temporal (collection order): first half = train, second half = holdout"
MODES = ("unlabeled", "labeled_train")


def _valid_rows(traces: list[dict]) -> list[tuple[int, dict]]:
    """(original index, trace) for every usable trace; the exclusion rule is the collector's (`error`)."""
    return [(i, t) for i, t in enumerate(traces) if not t.get("error")]


def _label(trace: dict, index: int, truth_bits: str | None) -> int:
    """Ground truth of one trace: the truth bit string when given, else the trace's own class bit."""
    return int(truth_bits[index] == "1") if truth_bits is not None else int(trace["bit"])


def split_rows(rows: list[tuple[int, dict]]) -> tuple[list, list]:
    """Temporal split: first half trains, second half is scored (both halves keep collection order)."""
    half = len(rows) // 2
    return rows[:half], rows[half:]


def _fit_threshold(mode: str, train: list[tuple[int, dict]], truth_bits: str | None):
    """Threshold + direction from the TRAIN half ONLY.

    `train` holds train rows exclusively, so a truth bit can only ever be read at a train index. The
    unlabeled fitter is handed the timings alone — no label, not even a train one."""
    if mode == "unlabeled":
        thr = unlabeled_threshold([t["ns"] for _, t in train])
        return thr, True, "ns>=threshold => bit=1 (direction fixed a priori by the leak hypothesis)"
    if mode != "labeled_train":
        raise ValueError(f"threshold mode must be one of {MODES}, got {mode!r}")
    c0 = [t["ns"] for i, t in train if _label(t, i, truth_bits) == 0]
    c1 = [t["ns"] for i, t in train if _label(t, i, truth_bits) == 1]
    if not c0 or not c1:
        return None, True, "train half has a single class: no threshold can be fitted"
    m0, m1 = statistics.median(c0), statistics.median(c1)
    hi_is_1 = m1 >= m0
    return (m0 + m1) / 2, hi_is_1, ("ns>=threshold => bit=1" if hi_is_1 else "ns<=threshold => bit=1")


def _confusion(pairs: list[tuple[int, int]]) -> dict:
    """pairs = [(truth, prediction)]; rates are null when a class is absent (never invented)."""
    tp = sum(1 for y, p in pairs if y == 1 and p == 1)
    fp = sum(1 for y, p in pairs if y == 0 and p == 1)
    tn = sum(1 for y, p in pairs if y == 0 and p == 0)
    fn = sum(1 for y, p in pairs if y == 1 and p == 0)
    n = len(pairs)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn, "n": n,
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else None,
        "false_negative_rate": fn / (fn + tp) if (fn + tp) else None,
        "accuracy": (tp + tn) / n if n else None,
    }


def _counts(pairs: list[tuple[int, int]]) -> dict:
    return {"0": sum(1 for y, _ in pairs if y == 0), "1": sum(1 for y, _ in pairs if y == 1)}


def heldout_report(traces: list[dict], truth_bits: str | None = None, *, mode: str = "unlabeled") -> dict:
    """Fit the threshold on the first half of the run, score FP/FN/accuracy on the second half.

    `truth_bits` is the ground-truth class string (same convention as translator.identify_leak); when
    omitted the traces' own `bit` field is used. Neither the fitter nor the direction ever sees a
    holdout label."""
    rows = _valid_rows(traces)
    train, holdout = split_rows(rows)
    base = {
        "split": SPLIT, "threshold_mode": mode, "holdout_labels_used_for_threshold": False,
        "n_train": len(train), "n_holdout": len(holdout),
    }
    if len(rows) < 4 or not train or not holdout:
        return {**base, "evaluated": False,
                "reason": "need >= 4 usable traces (2 train + 2 holdout); nothing was scored",
                "threshold_ns": None, "direction": None, "false_positive_rate": None,
                "false_negative_rate": None, "accuracy": None, "accuracy_ci95": None}
    thr, hi_is_1, direction = _fit_threshold(mode, train, truth_bits)
    if thr is None:
        return {**base, "evaluated": False, "reason": direction, "threshold_ns": None,
                "direction": None, "false_positive_rate": None, "false_negative_rate": None,
                "accuracy": None, "accuracy_ci95": None}

    def predict(ns: float) -> int:
        return int(ns >= thr) if hi_is_1 else int(ns <= thr)

    scored = [(_label(t, i, truth_bits), predict(t["ns"])) for i, t in holdout]
    in_sample = [(_label(t, i, truth_bits), predict(t["ns"])) for i, t in train]
    ho, tr = _confusion(scored), _confusion(in_sample)
    acc = ho["accuracy"]
    return {
        **base,
        "evaluated": True,
        "threshold_ns": thr,
        "direction": direction,
        "train_class_counts": _counts(in_sample),
        "holdout_class_counts": _counts(scored),
        "tp": ho["tp"], "fp": ho["fp"], "tn": ho["tn"], "fn": ho["fn"],
        "false_positive_rate": ho["false_positive_rate"],
        "false_negative_rate": ho["false_negative_rate"],
        "accuracy": acc,
        "accuracy_ci95": list(wilson_interval(ho["tp"] + ho["tn"], ho["n"])) if acc is not None else None,
        "in_sample_train": {"false_positive_rate": tr["false_positive_rate"],
                            "false_negative_rate": tr["false_negative_rate"],
                            "accuracy": tr["accuracy"],
                            "note": "train half, NOT the reported result; shown only for contrast"},
        "validation_threshold": VALIDATION_THRESHOLD,
        "validated_at_threshold": bool(acc is not None and acc >= VALIDATION_THRESHOLD),
    }
