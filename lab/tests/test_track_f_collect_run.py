"""Task 4 — Track F F04: frozen collection with a balanced, seeded class order + provenance manifest."""

import pytest

import lab.track_f.experiments.collect_run as collect_run
from lab.track_f.experiments.collect_run import collect_dataset


def test_collection_manifest_has_provenance(tmp_path):
    out = collect_dataset("vuln", n_per_class=40, scale=2000, seed=1, truth_dir=tmp_path / "truth")
    m = out["collection_manifest"]
    assert all(k in m for k in ("build", "host", "time", "source", "order"))
    assert m["order"] == "interleaved"
    assert m["exclusions"] == ["ns<=0"]


def test_raw_traces_kept_and_errors_flagged(tmp_path):
    out = collect_dataset("vuln", n_per_class=40, scale=2000, seed=1, truth_dir=tmp_path / "truth")
    assert len(out["traces"]) == 80
    assert out["n_excluded"] == sum(1 for t in out["traces"] if t.get("error"))


def test_class_bits_recorded_in_truth(tmp_path):
    truth = tmp_path / "truth"
    collect_dataset("vuln", n_per_class=10, scale=1000, seed=7, truth_dir=truth)
    assert (truth / "class_bits").exists() and (truth / "seed").exists()


def test_a_dropped_or_reordered_probe_row_is_refused(tmp_path, monkeypatch):
    """Labels are positional (holdout/translator index into the bit string), so a probe that loses,
    duplicates or reorders a row must fail loudly instead of mislabeling every later trace."""
    bits = collect_run._balanced_bits(4, 2)
    assert bits != bits[::-1]  # a palindromic class order would survive a reversal: the reorder case must be real
    real = collect_run.collect
    monkeypatch.setattr(collect_run, "collect", lambda *a, **k: real(*a, **k)[1:])  # one line lost
    with pytest.raises(RuntimeError):
        collect_dataset("vuln", n_per_class=4, scale=200, seed=2, truth_dir=tmp_path / "truth")
    monkeypatch.setattr(collect_run, "collect", lambda *a, **k: (rows := real(*a, **k)) + rows[:1])  # one line twice
    with pytest.raises(RuntimeError):
        collect_dataset("vuln", n_per_class=4, scale=200, seed=2, truth_dir=tmp_path / "truth_dup")
    monkeypatch.setattr(collect_run, "collect", lambda *a, **k: list(reversed(real(*a, **k))))
    with pytest.raises(RuntimeError):
        collect_dataset("vuln", n_per_class=4, scale=200, seed=2, truth_dir=tmp_path / "truth2")
    assert not (tmp_path / "truth").exists()  # nothing half-written: the guard fires before the truth dir
