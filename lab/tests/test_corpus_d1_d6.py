"""Corpus D1–D7 against the Revised spec minimum fields (§12)."""

import json
import statistics
from pathlib import Path

import pytest

from lab.common.curves import load_d1
from lab.corpus.d1_enrich import discriminant_ok, enrich_curve, factorize, point_on_curve
from lab.corpus.d2_benchmark import build_d2
from lab.corpus.d3_signatures import SETS, build_set
from lab.corpus.d4_enrich import build_d4
from lab.corpus.d5_verification import build_d5
from lab.corpus.d6_timing import DEFAULT_TRACES_PER_CLASS, build_d6, compiler
from lab.corpus.registry import build_registry
from lab.cve.catalog import CATALOG

ROOT = Path(__file__).resolve().parents[2]
D1 = json.loads((ROOT / "data/public-corpus/D1/curves.json").read_text())
D2 = json.loads((ROOT / "data/public-corpus/D2/ecdlp-benchmarks.json").read_text())
D3 = json.loads((ROOT / "data/public-corpus/D3/biased-signatures.json").read_text())
D4 = json.loads((ROOT / "data/public-corpus/D4/points.json").read_text())
D5 = json.loads((ROOT / "data/public-corpus/D5/verification.json").read_text())
D6 = [json.loads(x) for x in (ROOT / "data/public-corpus/D6/timing-traces.jsonl").read_text().splitlines()]


def test_d1_minimum_fields_and_generator_on_curve():
    required = {"curve_id", "p", "a", "b", "discriminant_ok", "#E", "subgroup_n", "cofactor_h",
                "largest_prime_factor", "category"}
    for c in D1["curves"]:
        assert required <= set(c)
        assert c["discriminant_ok"] is True
        assert c["generator_on_curve"] is True
        assert point_on_curve(int(c["p"]), int(c["a"]), int(c["b"]), int(c["Gx"]), int(c["Gy"]))
        assert int(c["#E"]) == int(c["subgroup_n"]) * int(c["cofactor_h"])
        assert int(c["largest_prime_factor"]) <= int(c["subgroup_n"])


def test_d1_toy_factorization_is_correct():
    n = 3930323867
    assert factorize(n) == [n]
    assert factorize(2 * 3 * 5) == [2, 3, 5]


def test_d2_is_benchmark_corpus_not_golden_vectors():
    for r in D2["trials"]:
        for k in ("curve_id", "algorithm", "n_bits", "trial", "operations", "cpu_cycles",
                  "wall_time_s", "memory_bytes", "recovered"):
            assert k in r
        assert r["cpu_cycles"] is None and r["memory_bytes"] is None  # not measured, not zero
    assert len(D2["trials"]) == 120
    assert len(D2["summary"]) == 6
    assert all(s["success_rate"] == 1.0 for s in D2["summary"])


def test_d2_slope_grows_with_n():
    bsgs = {s["n_bits"]: s["median_operations"] for s in D2["summary"] if s["algorithm"] == "bsgs"}
    assert bsgs[16] < bsgs[20] < bsgs[24]


def test_d3_has_two_sets_and_no_ground_truth():
    assert {s["set_id"] for s in D3["sets"]} == {s[0] for s in SETS}
    text = json.dumps(D3)
    for forbidden in ('"d":', '"k":', '"private_key"', '"nonce":'):
        assert forbidden not in text
    curves = load_d1()
    for s in D3["sets"]:
        c = curves[s["curve"]]
        assert len(s["signatures"]) == s["count"]
        assert point_on_curve(c.p, c.a, c.b, int(s["pubkey"]["x"]), int(s["pubkey"]["y"]))
        for sig in s["signatures"]:
            assert 0 < int(sig["r"]) < c.n and 0 < int(sig["s"]) < c.n


def test_d3_regenerates_identical_signatures_from_seed():
    a = build_set(*SETS[1])
    b = build_set(*SETS[1])
    assert a["signatures"] == b["signatures"] and a["key_id"] == b["key_id"]


def test_d4_point_validation_fields():
    for p in D4["points"]:
        for k in ("curve_id", "subgroup_class", "validator_result", "protocol_result", "on_curve"):
            assert k in p
        assert p["validator_result"] == ("accept" if p["class"] == "valid" else "reject")
        assert p["vulnerable_behavior"] == ("accept" if p["class"] in {"valid", "off_curve", "subgroup"} else "reject")


def test_d5_matrix_and_ed25519():
    assert len(D5["fixtures"]) == 12
    strict = {(r["fixture_id"], r["adapter"]): r["actual"] for r in D5["matrix"]}
    assert strict[("G-valid-0", "strict")] == "accept"
    assert strict[("G-malleable-0", "strict")] == "reject"
    assert strict[("G-ed25519-valid-0", "ed25519_strict")] == "accept"
    assert strict[("G-ed25519-noncanon-0", "ed25519_strict")] == "reject"
    for r in D5["matrix"]:
        if r["adapter"] in {"strict", "ed25519_strict"}:
            assert r["actual"] == r["expected"]


def test_d6_has_100k_measured_traces_with_cycles_and_separation():
    """Revised spec: 100 000 traces, `cpu_cycles` measured (no longer null), bit classes interleaved."""
    meta = json.loads((ROOT / "data/public-corpus/D6/timing-metadata.json").read_text())
    assert len(D6) == DEFAULT_TRACES_PER_CLASS * 4 == 100_000
    assert meta["total_traces"] == len(D6)
    assert meta["traces_per_class"] == DEFAULT_TRACES_PER_CLASS == 25_000
    assert meta["collector"] == "native-c"
    assert meta["cycles_counter"] in {"rdtsc", "cntvct_el0"}
    assert meta["host_suitable_for_cve_timing"] is False  # a stand-in workload, never sold as a CVE measurement
    for r in D6:
        for k in ("operation", "curve", "build", "mitigation", "trial", "cpu_cycles",
                  "timestamp_ns", "wall_time_ns", "leakage_label", "target"):
            assert k in r
        assert isinstance(r["cpu_cycles"], int) and r["cpu_cycles"] >= 0
        assert r["wall_time_ns"] >= 0  # 0 = shorter than one tick of the counter: a real measurement, not a missing one
    per_class: dict[tuple[str, int], int] = {}
    for r in D6:
        per_class[(r["target"], r["leakage_label"])] = per_class.get((r["target"], r["leakage_label"]), 0) + 1
    assert set(per_class.values()) == {DEFAULT_TRACES_PER_CLASS}
    # layout: targets × trials × bits — bit0 and bit1 of one trial are adjacent (measured back to back)
    for offset in (0, 2 * DEFAULT_TRACES_PER_CLASS):
        block = D6[offset:offset + 2 * DEFAULT_TRACES_PER_CLASS]
        assert {r["target"] for r in block} == {block[0]["target"]}
        for trial in (0, 1, DEFAULT_TRACES_PER_CLASS // 2, DEFAULT_TRACES_PER_CLASS - 1):
            a, b = block[2 * trial], block[2 * trial + 1]
            assert (a["trial"], a["leakage_label"]) == (trial, 0)
            assert (b["trial"], b["leakage_label"]) == (trial, 1)


def _d6_medians(key):
    return {(t, b): statistics.median(x[key] for x in D6 if x["target"] == t and x["leakage_label"] == b)
            for t in ("vuln", "ct") for b in (0, 1)}


@pytest.mark.parametrize("key", ["wall_time_ns", "cpu_cycles"])
def test_d6_leak_is_visible_in_both_time_and_cycles(key):
    med = _d6_medians(key)
    assert med[("vuln", 1)] > med[("vuln", 0)] * 10      # variable-time: the bit decides the work
    assert 0.5 < med[("ct", 1)] / med[("ct", 0)] < 2     # constant-time: both bits cost the same
    meta = json.loads((ROOT / "data/public-corpus/D6/timing-metadata.json").read_text())
    flat = {f"{t}_bit{b}": v for (t, b), v in med.items()}
    assert meta["median_ns"] == {f"{t}_bit{b}": v for (t, b), v in _d6_medians("wall_time_ns").items()}
    if key == "cpu_cycles":
        assert meta["median_cpu_cycles"] == flat
    else:
        assert med[("vuln", 0)] <= 40  # the leak-free side of the vulnerable build is below the timer resolution


def test_d6_builder_python_fallback_has_no_cycles(tmp_path):
    """Without a C compiler the builder still works and says so: cpu_cycles null, collector recorded."""
    rows, meta = build_d6(20, "python")
    assert len(rows) == 80 and meta["collector"] == "python-synthetic" and meta["cycles_counter"] == "none"
    assert {r["cpu_cycles"] for r in rows} == {None}
    assert meta["total_traces"] == 80


@pytest.mark.skipif(compiler() is None, reason="needs a C compiler for the native D6 probe")
def test_d6_builder_native_small_run_matches_the_committed_shape(tmp_path):
    from lab.corpus.d6_timing import write_d6

    out, meta_path = write_d6(tmp_path / "t.jsonl", tmp_path / "m.json", 25, "native")
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    meta = json.loads(meta_path.read_text())
    assert len(rows) == 100 and meta["total_traces"] == 100
    assert meta["collector"] == "native-c" and meta["compiler"]
    assert all(isinstance(r["cpu_cycles"], int) for r in rows) if meta["cycles_counter"] != "none" else True
    assert {k for k in rows[0]} == {k for k in D6[0]}  # same shape as the committed corpus


def test_d7_dossiers_have_revised_fields():
    for path in sorted((ROOT / "data/public-corpus/D7").glob("CVE-*.json")):
        d = json.loads(path.read_text())
        for k in ("cwe", "precondition", "root_cause", "impact"):
            assert d[k]
    assert {c.cve for c in CATALOG} == {p.stem for p in (ROOT / "data/public-corpus/D7").glob("CVE-*.json")}


def test_registry_covers_d1_to_d8_with_artifacts():
    reg = build_registry(ROOT)
    assert {e["id"] for e in reg["entries"]} == {f"D{i}" for i in range(1, 9)}
    for e in reg["entries"]:
        assert e["artifacts"], f"{e['id']} has no artifact"
