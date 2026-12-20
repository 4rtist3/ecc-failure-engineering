"""Task 6 — Track E sweep E05 (success rate + Wilson CI, failures kept)."""

import json

import pytest

from lab.track_e.experiments.run_e import GRID, sweep


def test_grid_is_fixed_before_run():
    # Grid chốt trước: có ít nhất một cấu hình dễ và một cấu hình thiếu chữ ký.
    counts = {g["count"] for g in GRID}
    assert min(counts) <= 4 and max(counts) >= 6


def test_sweep_reports_rate_and_ci_including_failures(tmp_path):
    rows = sweep(seeds=[1, 2, 3, 4, 5], runs_root=tmp_path)
    assert any(r["success_rate"] == 1.0 for r in rows)   # cấu hình dễ
    assert any(r["success_rate"] < 1.0 for r in rows)    # cấu hình khó giữ lại
    for r in rows:
        assert r["trials"] == 5
        assert r["ci_low"] <= r["success_rate"] <= r["ci_high"]
        assert r["failures_kept"] is True


def test_grid_leak_bits_are_meaningful():
    from lab.common.curves import load_d1

    curves = load_d1()
    for g in GRID:
        if "known_bits" in g:
            bitlen = curves[g["curve"]].n.bit_length()
            assert g["known_bits"] < bitlen - 16, g  # not "almost the whole nonce is known"


ROW_KEYS = {"N", "trials", "recovered", "rate", "ci_low", "ci_high"}


@pytest.mark.slow
def test_e_sweep_covers_N_around_60_p521(tmp_path):
    from lab.track_e.experiments.run_e import sweep_n_p521

    rows = sweep_n_p521(seeds=[1, 2, 3], runs_root=tmp_path)
    ns = [r["N"] for r in rows]
    assert min(ns) < 60 < max(ns) and 60 in ns
    for r in rows:
        assert ROW_KEYS <= set(r)
        assert r["trials"] == 3 and 0 <= r["recovered"] <= 3
        assert r["ci_low"] <= r["rate"] <= r["ci_high"]
    # non-vacuous: the sweep must actually SHOW the transition (below the LLL threshold fails, above succeeds)
    by_n = {r["N"]: r for r in rows}
    assert by_n[min(ns)]["rate"] == 0.0, rows
    assert by_n[max(ns)]["rate"] > 0.0 and by_n[max(ns)]["rate"] > by_n[min(ns)]["rate"], rows
    assert list(tmp_path.glob("track-e/*/sweep_n.json"))


#: Two N for the non-slow smoke test — both far below the information-theoretic bound 521/9 ≈ 58 signatures.
SMOKE_NS = [8, 24]


def test_sweep_n_p521_smoke(tmp_path):
    """The default suite (`-m 'not slow'`) must still TOUCH `sweep_n_p521` (14B-107).

    The full 0→1 transition (11 N × 3 seeds, ~2 minutes) stays `slow`; this one proves in a few seconds that
    the sweep runs, returns the documented rows and writes its artifact — and that below the information-
    theoretic bound (N signatures leak only N × 9 bits about a 521-bit nonce) nothing is "recovered", so a
    false positive cannot slip through as a success.
    """
    from lab.track_e.experiments.run_e import P521_ZERO_MSB_BITS, sweep_n_p521

    rows = sweep_n_p521(seeds=[1, 2], runs_root=tmp_path, ns=SMOKE_NS)

    assert [r["N"] for r in rows] == SMOKE_NS
    for r in rows:
        assert ROW_KEYS <= set(r)
        assert r["trials"] == 2 and 0 <= r["recovered"] <= 2
        assert r["rate"] == r["recovered"] / 2
        assert 0.0 <= r["ci_low"] <= r["rate"] <= r["ci_high"] <= 1.0
    assert rows[0]["N"] * P521_ZERO_MSB_BITS < 521, "SMOKE_NS[0] không còn dưới ngưỡng lý thuyết thông tin"
    assert rows[0]["rate"] == 0.0, rows

    written = sorted(tmp_path.glob("track-e/*/sweep_n.json"))
    assert len(written) == 1, written
    doc = json.loads(written[0].read_text())
    assert doc["curve"] == "P-521" and doc["zero_msb_bits"] == P521_ZERO_MSB_BITS
    assert doc["seeds"] == [1, 2] and [r["N"] for r in doc["rows"]] == SMOKE_NS


def test_ctf_corpus_leak_is_meaningful():
    """Every ctf-style instance the corpus SHIPS must leak a meaningful amount — measured on the committed
    files, not grepped out of the generator's source.

    The old version regexed `known_bits=(\\d+)` from `inspect.getsource(ctf_corpus.build)`: it saw the two
    8-bit instances and never saw the window instance at all, so the corpus shipped an instance leaking 244 of
    256 nonce bits while this test stayed green. The window rule is the one the sweep grid already enforces
    (`known_bits < bitlen - 16`, "not almost the whole nonce is known"); the two single-sided instances keep
    the stricter `<= 12` they always had — 48 signatures, so a small leak is enough to stay solvable. `linear`
    is algebraic and must carry no bit-leak field at all. (The five `synthetic` instances of
    `lab/corpus/d8_low_entropy.py` are NOT covered by this rule: there a narrow nonce is the point of the
    instance, and they are guarded by their solver outcome in `lab/tests/test_corpus_d8.py`.)
    """
    import json
    from pathlib import Path

    from lab.common.curves import load_d1

    d8 = Path(__file__).resolve().parents[2] / "data" / "public-corpus" / "D8"
    bitlen = load_d1()["secp256k1"].n.bit_length()
    docs = {stem: json.loads((d8 / f"{stem}.json").read_text())
            for stem in ("msb_known", "lsb_known", "window", "linear")}

    for stem in ("msb_known", "lsb_known"):
        assert docs[stem]["known_bits"] <= 12, stem
    leaked = docs["window"]["high_bits"] + docs["window"]["low_bits"]
    assert leaked < bitlen - 16, (leaked, bitlen)
    assert not {"known_bits", "high_bits", "low_bits"} & set(docs["linear"])
    assert len(docs["linear"]["signatures"]) == 2
