"""Task 4 — Track F F04: frozen interleaved collection + provenance manifest."""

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
