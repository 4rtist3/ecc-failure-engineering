"""Corpus D1–D7 against the Revised spec minimum fields (§12)."""

import json
import statistics
from pathlib import Path

import pytest

from lab.common.curves import load_d1
from lab.corpus.d1_enrich import discriminant_ok, factorize, point_on_curve
from lab.corpus.d3_signatures import SETS, build_set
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
        assert c["discriminant_ok"] is (c["category"] != "singular")
        # the flag is recomputed from the curve's own coefficients, so a file edited by hand cannot keep a
        # flag the maths does not support (12-B MINOR-13: the function was imported here and never called)
        assert discriminant_ok(int(c["p"]), int(c["a"]), int(c["b"])) is c["discriminant_ok"]
        assert c["generator_on_curve"] is True
        assert point_on_curve(int(c["p"]), int(c["a"]), int(c["b"]), int(c["Gx"]), int(c["Gy"]))
        assert int(c["#E"]) == int(c["subgroup_n"]) * int(c["cofactor_h"])
        assert int(c["largest_prime_factor"]) <= int(c["subgroup_n"])


D1_CATEGORIES = {"toy", "standard", "smooth", "anomalous", "singular", "supersingular"}


def test_d1_has_unsafe_teaching_curves():
    from lab.common.curves import count_points
    by_cat = {}
    for c in D1["curves"]:
        assert c["category"] in D1_CATEGORIES
        by_cat.setdefault(c["category"], []).append(c)
    for cat in ("smooth", "anomalous", "singular", "supersingular"):
        assert by_cat.get(cat), f"missing {cat} teaching curve"
        for c in by_cat[cat]:
            assert c["unsafe_reason"] and len(c["unsafe_reason"]) > 20
            assert int(c["p"]) < 2**22  # toy size: teaching case only
    # smooth: #E factors into tiny primes, so Pohlig-Hellman collapses the work
    c = by_cat["smooth"][0]
    p = int(c["p"])
    N = count_points(p, int(c["a"]), int(c["b"]))
    assert N == int(c["#E"]) and max(factorize(N)) <= 23 and int(c["largest_prime_factor"]) <= 13
    # anomalous: #E(F_p) = p
    c = by_cat["anomalous"][0]
    assert count_points(int(c["p"]), int(c["a"]), int(c["b"])) == int(c["p"]) == int(c["#E"])
    assert c["anomalous"] is True and c["analysis_only"] is True
    # singular: discriminant 0 mod p
    c = by_cat["singular"][0]
    p, a, b = int(c["p"]), int(c["a"]), int(c["b"])
    assert (4 * a**3 + 27 * b * b) % p == 0 and c["discriminant_ok"] is False
    # supersingular: #E = p + 1 (trace 0), embedding degree <= 2
    c = by_cat["supersingular"][0]
    p = int(c["p"])
    assert count_points(p, int(c["a"]), int(c["b"])) == p + 1 == int(c["#E"])
    assert c["embedding_degree"] <= 2 and c["analysis_only"] is True
    # safe/regular curves are not flagged as anomalous
    assert not any(x.get("anomalous") for x in D1["curves"] if x["category"] in ("toy", "standard"))


def test_d1_toy_factorization_is_correct():
    n = 3930323867
    assert factorize(n) == [n]
    assert factorize(2 * 3 * 5) == [2, 3, 5]


def test_d1_toy_curves_are_regenerated_by_the_committed_generator():
    """`lab.tools.gen_toy_curves` must reproduce the COMMITTED toy curves — the generator label included.

    The label is a claim, not decoration: `bsgs-hasse+brute` says the Hasse-interval order was cross-checked
    against a brute-force point count, and the corpus says so for toy16/toy20. A generator that silently
    stopped reaching that label would leave the corpus asserting a cross-check that never ran.
    """
    import random

    from lab.tools.gen_toy_curves import find_prime_order_curve

    rng = random.Random(D1["seed"])
    generated = {c["name"]: c for c in (find_prime_order_curve(bits, rng) for bits in (16, 20, 24, 28, 32))}
    committed = {c["name"]: c for c in D1["curves"] if c["source"] == "generated"}
    assert set(generated) == set(committed) == {"toy16", "toy20", "toy24", "toy28", "toy32"}
    for name, got in generated.items():
        want = committed[name]
        assert got["generator"] == want["generator"], f"{name}: generator label drifted"
        for key in ("p", "a", "b", "Gx", "Gy", "n", "h", "source"):
            assert str(got[key]) == str(want[key]), f"{name}.{key} drifted"
    assert [committed[n]["generator"] for n in ("toy16", "toy20")] == ["bsgs-hasse+brute", "bsgs-hasse+brute"]
    assert {committed[n]["generator"] for n in ("toy24", "toy28", "toy32")} == {"bsgs-hasse"}


def test_d1_is_rebuilt_byte_for_byte_by_the_documented_two_step_pipeline(tmp_path):
    """The documented D1 regeneration is TWO steps: `gen_toy_curves` writes only the generated curves, then
    `d1_enrich` adds the teaching curves and every derived field. Running the first step alone would leave a
    corpus without them, so this pins the whole pipeline against the committed file."""
    from lab.corpus.d1_enrich import build_d1
    from lab.tools.gen_toy_curves import build_toy_curves

    step1 = tmp_path / "curves.json"
    step1.write_text(json.dumps(build_toy_curves([16, 20, 24, 28, 32], D1["seed"]), indent=2) + "\n")
    rebuilt = json.dumps(build_d1(step1), indent=2, ensure_ascii=False) + "\n"
    assert rebuilt == (ROOT / "data/public-corpus/D1/curves.json").read_text()


def test_d2_is_benchmark_corpus_not_golden_vectors():
    for r in D2["trials"]:
        for k in ("curve_id", "algorithm", "n_bits", "trial", "operations", "cpu_cycles",
                  "wall_time_s", "memory_bytes", "recovered"):
            assert k in r
        # cycle column: a labelled perf-counter value, or null with the concrete reason — never a silent 0
        assert ((r["cpu_cycles"] > 0 and r["cpu_cycles_counter"])
                or (r["cpu_cycles"] is None and r["cpu_cycles_null_reason"]))
        assert r["memory_bytes"] > 0 and r["cpu_seconds"] > 0  # measured for real in the container
    assert len(D2["trials"]) == 120
    assert len(D2["summary"]) == 6
    assert all(s["success_rate"] == 1.0 for s in D2["summary"])
    m = D2["measurement"]
    assert m["algorithms_in_source"] == ["bsgs", "rho"] and "exhaustive" in m["solver_implementations"]
    assert "toy16/toy20/toy24" in m["source_scope"] and "not benchmarked" in m["source_scope"]


def test_d2_container_measurement_is_real_and_labelled():
    """cpu_seconds / memory_bytes are measured, not estimated; the cycle column is measured or null with a reason."""
    m = D2["measurement"]
    assert m["cpu_cycles"] is None  # no corpus-level aggregate: the numbers live in the rows and summary medians
    if m["cpu_cycles_counter"]:
        assert m["cpu_cycles_counter"]["type"] == "perf_event_open(PERF_COUNT_HW_CPU_CYCLES)"
        assert "per row" in m["cpu_cycles_null_reason"]  # the corpus-level field is null on purpose, and says why
    else:
        assert "perf_event_open(CPU_CYCLES)" in m["cpu_cycles_null_reason"]
    assert "getrusage" in m["cpu_seconds_source"] and "ru_maxrss" in m["memory_bytes_source"]
    assert "isolated" in m["measurement_isolation"] or "fresh interpreter" in m["measurement_isolation"]
    for r in D2["trials"]:
        # a row either carries a measured value (no reason) or the corpus-level reason for a null column
        assert r["cpu_cycles_null_reason"] == (None if r["cpu_cycles"] is not None else m["cpu_cycles_null_reason"])
        assert abs(r["cpu_seconds"] - (r["cpu_user_seconds"] + r["cpu_sys_seconds"])) < 1e-8
        assert r["cpu_seconds"] > 0 and r["cpu_user_seconds"] >= 0 and r["cpu_sys_seconds"] >= 0
        # ru_maxrss is a process high-water mark: it can only grow inside one isolated child
        assert r["memory_bytes"] >= r["memory_baseline_bytes"] > 0
        assert r["container_recovered"] is True
        if m["timer_ticks_counter"]:
            assert r["timer_counter"] == m["timer_ticks_counter"]["type"] and r["timer_ticks"] > 0
    for s in D2["summary"]:
        assert s["container_success_rate"] == 1.0 and s["median_cpu_seconds"] > 0


def test_d2_slope_grows_with_n():
    bsgs = {s["n_bits"]: s["median_operations"] for s in D2["summary"] if s["algorithm"] == "bsgs"}
    assert bsgs[16] < bsgs[20] < bsgs[24]


def test_d2_summary_is_recomputed_from_the_committed_trials():
    """The summary rows are a pure function of the trial rows: recomputing them from the committed corpus must
    reproduce the committed summary exactly (6 groups, every field)."""
    from lab.corpus.d2_benchmark import summarize_groups

    assert summarize_groups(D2["trials"]) == D2["summary"]


def test_d2_medians_skip_rows_that_were_not_measured():
    """A group that mixes measured and unmeasured rows must median over the measured rows alone: reading a
    missing column as a number would either crash or silently skew the median."""
    from lab.corpus.d2_benchmark import summarize_groups

    measured = [dict(D2["trials"][0], trial=t, cpu_cycles=100 * (t + 1), cpu_seconds=0.001 * (t + 1),
                     memory_bytes=1000 * (t + 1), timer_ticks=10 * (t + 1)) for t in range(2)]
    unmeasured = dict(D2["trials"][0], trial=2, cpu_cycles=None)
    for key in ("timer_ticks", "timer_counter", "cpu_seconds", "cpu_user_seconds", "cpu_sys_seconds",
                "memory_bytes", "memory_baseline_bytes", "container_operations", "container_recovered"):
        unmeasured.pop(key, None)

    (summary,) = summarize_groups(measured + [unmeasured])
    assert summary["trials"] == 3  # the historical columns still cover the whole group
    assert summary["median_cpu_cycles"] == 150  # (100 + 200) / 2 — the unmeasured row is not a 0
    assert summary["median_timer_ticks"] == 15
    assert summary["median_cpu_seconds"] == 0.0015
    assert summary["median_memory_bytes"] == 1500
    assert summary["container_success_rate"] == 1.0


def test_d3_has_biased_sets_controls_and_no_ground_truth():
    from lab.corpus.d3_signatures import CONTROL_SETS

    ids = {s["set_id"] for s in D3["sets"]}
    assert {s[0] for s in SETS} <= ids
    assert set(CONTROL_SETS) <= ids
    text = json.dumps(D3)
    for forbidden in ('"d":', '"k":', '"private_key"', '"nonce":', '"seed"'):
        assert forbidden not in text
    curves = load_d1()
    for s in D3["sets"]:
        c = curves[s["curve"]]
        assert len(s["signatures"]) == s["count"]
        assert point_on_curve(c.p, c.a, c.b, int(s["pubkey"]["x"]), int(s["pubkey"]["y"]))
        for sig in s["signatures"]:
            assert 0 < int(sig["r"]) < c.n and 0 < int(sig["s"]) < c.n
        if s.get("control") == "negative_no_bias_rfc6979":
            assert s["nonce_class"] == "rfc6979_deterministic" and not any(x["repeated_r"] for x in s["signatures"])
        if s.get("control") == "positive_algebraic_nonce_reuse":
            assert len({x["r"] for x in s["signatures"]}) == 1 and s["signatures"][1]["repeated_r"] is True
            # algebraic recovery from the public pair works and matches Q (no secret in artifact)
            c_ = c
            h1, r1, s1 = int(s["signatures"][0]["msg_hash"], 16), int(s["signatures"][0]["r"]), int(s["signatures"][0]["s"])
            h2, r2, s2 = int(s["signatures"][1]["msg_hash"], 16), int(s["signatures"][1]["r"]), int(s["signatures"][1]["s"])
            assert r1 == r2, "the recovery below assumes the reused nonce, i.e. one shared r"
            k = ((h1 - h2) * pow(s1 - s2, -1, c_.n)) % c_.n
            d = ((s1 * k - h1) * pow(r1, -1, c_.n)) % c_.n
            from lab.common.ec import mul
            assert mul(c_, d, c_.G) == (int(s["pubkey"]["x"]), int(s["pubkey"]["y"]))


def test_d3_public_artifact_has_no_key_seed():
    """The artifact ships no key material: no d/k/nonce/seed field and no seed VALUE.

    The generator's seeds ARE committed in `lab/corpus/d3_signatures.py` — these are lab keys, so
    the corpus is regenerable from source by design; what must never reach the public artifact is
    the key/nonce material itself, and the emitted `ground_truth` says exactly that.
    """
    def keys(o):
        if isinstance(o, dict):
            for k, v in o.items():
                yield k
                yield from keys(v)
        elif isinstance(o, list):
            for v in o:
                yield from keys(v)
    for k in keys(D3):
        assert "seed" not in k.lower() and "private" not in k.lower() and k not in ("d", "k", "nonce")
    for s in D3["sets"]:
        seed = SETS_BY_ID.get(s["set_id"])
        if seed and seed > 10**6:  # short seeds would match digits inside big integers by chance
            assert str(seed) not in json.dumps(s)
        assert "pubkey" in s and s["signatures"]  # the solver still has what it needs
    # evaluator-side check still possible: regenerating internally gives dG == Q
    from lab.common.ec import mul
    from lab.track_e.hnp import biased_signatures
    c = load_d1()["toy32"]
    d, Q, _ = biased_signatures(c, 3, 8, SETS_BY_ID["D3-toy32-msb8-40"])
    assert mul(c, d, c.G) == Q


def test_d3_regenerates_identical_signatures_from_seed():
    a = build_set(*SETS[1])
    b = build_set(*SETS[1])
    assert a["signatures"] == b["signatures"] and a["key_id"] == b["key_id"]


def test_d4_point_validation_fields():
    for p in D4["points"]:
        for k in ("curve_id", "point_class", "subgroup_class", "validator_result", "protocol_result", "on_curve"):
            assert k in p
        assert p["point_class"] == p["class"]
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
        assert "cve_tag" in r
        # expected is per-adapter (lax/weak deliberately accept high-s; other-scheme adapters are n_a)
        assert r["actual"] == r["expected"], r
        assert r["match"] is True and r["expected_basis"]
        if r["adapter"] in {"strict", "ed25519_strict", "jwt_es256_strict"}:
            assert r["expected"] == r["expected_policy"]
    assert all(r["match"] for r in D5["matrix"])


def test_d2_d3_d5_record_their_spec_field_mapping():
    """D2, D3 and D5 rename or split the spec's minimum fields, so each artifact states the mapping itself —
    the convention D6 already used. The committed file must carry exactly the string its builder emits, so a
    regeneration can never silently drop it."""
    from lab.corpus.d2_benchmark import SPEC_FIELD_MAPPING as D2_MAP
    from lab.corpus.d3_signatures import SPEC_FIELD_MAPPING as D3_MAP
    from lab.corpus.d5_verification import SPEC_FIELD_MAPPING as D5_MAP

    assert D2["spec_field_mapping"] == D2_MAP
    assert D3["spec_field_mapping"] == D3_MAP
    assert D5["spec_field_mapping"] == D5_MAP
    # the mapping has to name what it explains, not just exist
    assert "wall_time_s" in D2_MAP and "memory_bytes" in D2_MAP
    assert "sets[].signatures[]" in D3_MAP
    assert "encoding_class" in D5_MAP and "fixtures[].id" in D5_MAP
    # every spec field the mapping claims is present really is
    assert {"curve_id", "algorithm", "n_bits", "trial", "operations", "cpu_cycles", "wall_time_s",
            "memory_bytes", "recovered"} <= set(D2["trials"][0])
    assert {"key_id", "curve", "nonce_class", "leaked_bits_class", "signer_version"} <= set(D3["sets"][0])
    assert {"msg_hash", "r", "s", "repeated_r"} <= set(D3["sets"][0]["signatures"][0])
    assert {"scheme", "library", "version", "expected", "actual", "cve_tag"} <= set(D5["matrix"][0])
    assert {"encoding_class", "canonical"} <= set(D5["fixtures"][0])


def test_d6_has_100k_measured_traces_with_cycles_and_separation():
    """Revised spec: 100 000 traces, `cpu_cycles` measured (no longer null), bit classes interleaved."""
    meta = json.loads((ROOT / "data/public-corpus/D6/timing-metadata.json").read_text())
    assert len(D6) == DEFAULT_TRACES_PER_CLASS * 4 == 100_000
    assert meta["total_traces"] == len(D6)
    assert meta["traces_per_class"] == DEFAULT_TRACES_PER_CLASS == 25_000
    assert meta["collector"] == "native-c"
    assert meta["cycles_counter"] in {"rdtsc", "cntvct_el0"}
    # the column name is the spec's, the unit is not core cycles — both stated next to the data
    assert meta["cpu_cycles_unit"] == {"rdtsc": "rdtsc_ticks", "cntvct_el0": "cntvct_el0_ticks"}[meta["cycles_counter"]]
    assert "not comparable" in meta["cpu_cycles_vs_d2"]
    assert "timestamp_ns" in meta["spec_field_mapping"]
    # Revised spec §12 D6 minimum fields (timestamp stored with a unit suffix) plus the two extra columns
    assert set(D6[0]) == {"operation", "curve", "build", "mitigation", "trial", "cpu_cycles", "timestamp_ns",
                          "leakage_label", "wall_time_ns", "target"}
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
    # layout: 4 records per trial — the vuln and ct targets are measured back to back (pair interleave)
    # and the target that goes first alternates per trial, so drift cannot bias one side
    for trial in (0, 1, DEFAULT_TRACES_PER_CLASS // 2, DEFAULT_TRACES_PER_CLASS - 1):
        block = D6[4 * trial:4 * trial + 4]
        order = ("ct", "vuln") if trial % 2 else ("vuln", "ct")
        assert [(r["target"], r["leakage_label"]) for r in block] == [(t, b) for t in order for b in (0, 1)]
        assert {r["trial"] for r in block} == {trial}
    assert all(r["trial"] == i // 4 for i, r in enumerate(D6))


def test_d6_timestamps_come_from_the_measurement_and_pairs_are_interleaved():
    """Review item L12: the stamp belongs to the measurement record, and the pair is a small slice of the run."""
    meta = json.loads((ROOT / "data/public-corpus/D6/timing-metadata.json").read_text())
    stamps = [r["timestamp_ns"] for r in D6]
    assert stamps == sorted(stamps)  # measurement order on a monotonic clock
    assert meta["measure_span_ns"] == stamps[-1] - stamps[0] > 0
    assert "monotonic" in meta["timestamp_source"].lower()
    interleave = meta["interleave"]
    assert interleave["rounds"] == DEFAULT_TRACES_PER_CLASS and interleave["records_per_pair"] == 4
    assert "alternating" in interleave["target_order"] and "interleave" in interleave["method"]
    for trial in (0, 1, DEFAULT_TRACES_PER_CLASS // 2, DEFAULT_TRACES_PER_CLASS - 1):
        block = D6[4 * trial:4 * trial + 4]
        # both targets of one pair sit inside a tiny fraction of the whole run
        assert block[-1]["timestamp_ns"] - block[0]["timestamp_ns"] < meta["measure_span_ns"] / 100
        assert {r["target"] for r in block} == {"vuln", "ct"}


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


def test_d6_builder_python_fallback_has_no_cycles():
    """Without a C compiler the builder still works and says so: cpu_cycles null, collector recorded."""
    rows, meta = build_d6(20, "python")
    assert len(rows) == 80 and meta["collector"] == "python-synthetic" and meta["cycles_counter"] == "none"
    assert {r["cpu_cycles"] for r in rows} == {None}
    assert meta["total_traces"] == 80
    # same layout as the native collector: pairs interleaved, stamps taken at measurement time
    assert [r["target"] for r in rows[:4]] == ["vuln", "vuln", "ct", "ct"]
    assert [r["target"] for r in rows[4:8]] == ["ct", "ct", "vuln", "vuln"]
    assert [r["timestamp_ns"] for r in rows] == sorted(r["timestamp_ns"] for r in rows)
    assert meta["interleave"]["rounds"] == 20


def test_d6_corpus_file_stays_within_its_size_budget():
    size = (ROOT / "data/public-corpus/D6/timing-traces.jsonl").stat().st_size
    assert 0 < size <= 25_000_000  # 100 000 traces must stay under the ~25 MB budget


@pytest.mark.skipif(compiler() is None, reason="needs a C compiler for the native D6 probe")
def test_d6_builder_native_small_run_matches_the_committed_shape(tmp_path):
    from lab.corpus.d6_timing import write_d6

    out, meta_path = write_d6(tmp_path / "t.jsonl", tmp_path / "m.json", 25, "native")
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    meta = json.loads(meta_path.read_text())
    assert len(rows) == 100 and meta["total_traces"] == 100
    assert meta["collector"] == "native-c" and meta["compiler"]
    if meta["cycles_counter"] != "none":
        assert all(isinstance(r["cpu_cycles"], int) for r in rows)
    else:
        # no hardware counter on this architecture: the column must stay null, never 0 and never estimated
        assert all(r["cpu_cycles"] is None for r in rows)
    assert {k for k in rows[0]} == {k for k in D6[0]}  # same shape as the committed corpus


SETS_BY_ID = {s[0]: s[4] for s in SETS}


def test_d7_dossiers_have_precondition_root_cause_impact():
    paths = sorted((ROOT / "data/public-corpus/D7").glob("CVE-*.json"))
    assert len(paths) == 7
    for path in paths:
        d = json.loads(path.read_text())
        for k in ("precondition", "root_cause", "impact"):
            assert isinstance(d[k], str) and d[k].strip(), (path.name, k)
    for m in CATALOG:
        assert m.precondition and m.root_cause and m.impact


def test_cve_2019_9155_dossier_exists():
    d = json.loads((ROOT / "data/public-corpus/D7/CVE-2019-9155.json").read_text())
    assert d["cve"] == "CVE-2019-9155" and "OpenPGP.js" in d["component"]
    assert d["track"] == "D" and d["language"] == "javascript"
    assert "invalid" in d["vuln_class"].lower()
    # wave 14: a REAL OpenPGP.js build measured the residue oracle, so this is no longer a documented-only
    # dossier — but full key recovery was NOT attempted, so it may never claim `reproduced`
    assert d["status"] == "partially_reproduced" and d["evidence"]["kind"] == "real_build"
    att = d["attempt"]
    assert att["tier"] == "real_build" and att["ok"] is True and att["partial"] is True
    assert att["version"] == "4.2.0"
    assert att["raw_logs"] == ["evidence/cve/CVE-2019-9155/openpgp-4.2.0.stdout.json",
                               "evidence/cve/CVE-2019-9155/openpgp-4.3.0.stdout.json"]
    assert d["evidence"]["relative_path"] == "evidence/cve/CVE-2019-9155/openpgp-4.2.0.stdout.json"
    assert "Full key recovery not attempted" in att["reason"]
    assert "4.2.0" in att["reason"] and "4.3.0" in att["reason"]
    assert any("CVE-2019-9155" in s for s in d["provenance"]["sources"])
    assert "feedback" in (d["root_cause"] + d["impact"]).lower()
    assert "CVE-2019-9155" in {m.cve for m in CATALOG}
    # `affected` is NVD's bound (versionEndIncluding 4.2.0) and `fixed` is what the cited OSV advisory
    # records (4.3.0); npm ships 4.2.1 and 4.2.2 in between, so the note has to keep that gap open
    assert d["affected"] == "<=4.2.0" and d["fixed"] == "4.3.0"
    m = next(m for m in CATALOG if m.cve == "CVE-2019-9155")
    assert (m.affected, m.fixed) == ("<=4.2.0", "4.3.0")
    for note in (d["provenance"]["note"], m.note):
        assert all(tok in note for tok in ("OSV", "4.2.1", "4.2.2")), "the two-source gap must stay disclosed"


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


def test_d2_cpu_cycles_measured_or_labelled_null():
    d2 = json.loads((ROOT / "data/public-corpus/D2/ecdlp-benchmarks.json").read_text())
    m = d2["measurement"]
    assert d2["trials"]
    if m.get("cpu_cycles_counter"):  # measured: every row non-null, counter type labelled
        assert m["cpu_cycles_counter"]["type"]
        for r in d2["trials"]:
            assert r["cpu_cycles"] is not None and r["cpu_cycles"] > 0
            assert r["cpu_cycles_counter"] == m["cpu_cycles_counter"]["type"]
    else:  # honest null: must say why
        assert m.get("cpu_cycles_null_reason")
        for r in d2["trials"]:
            assert r["cpu_cycles"] is None and r["cpu_cycles_null_reason"]


def test_d2_cycle_column_is_a_cpu_clock_not_the_generic_timer():
    """A measured cycle column must scale like a core clock, not like the 25 MHz ARM generic timer.

    `timer_ticks` (cntvct_el0) and `cpu_cycles` (perf CPU_CYCLES) are read around the same solver call, so
    their ratio is the ratio of the two frequencies. If someone ever wired the tick counter into the cycle
    column, the cycles-per-CPU-second ratio would collapse to ~2.5e7 instead of ~1e9.
    """
    m = D2["measurement"]
    if not m.get("cpu_cycles_counter"):
        pytest.skip("cycle column is null in this corpus build (no CAP_PERFMON in the measurement container)")
    ratios = [r["cpu_cycles"] / r["cpu_seconds"] for r in D2["trials"] if r["cpu_seconds"] > 0]
    assert len(ratios) == len(D2["trials"]) == 120
    assert all(1e8 < x < 1e11 for x in ratios), f"cycles per CPU second out of range: {min(ratios):.3e}..{max(ratios):.3e}"
    if m.get("timer_ticks_counter"):
        hz = m["timer_ticks_counter"]["hz"]
        ticks_per_cycle = statistics.median(r["timer_ticks"] / r["cpu_cycles"] for r in D2["trials"])
        # timer_hz / core_hz, with the core clock inside the same 1e8..1e11 Hz band asserted above
        assert hz / 1e11 < ticks_per_cycle < hz / 1e8
