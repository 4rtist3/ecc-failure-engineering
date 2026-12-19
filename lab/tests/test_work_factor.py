"""W_eff model: min-selection, CRT remaining space, HNP candidate space, verifier bypass."""

import pytest

from lab.work_factor import (
    ecdlp_generic, effective, hnp, nonce_reuse, oracle_crt, pohlig_hellman, timing,
    track_table, verifier_bypass,
)


def test_effective_picks_minimum_component():
    e = effective([ecdlp_generic(1 << 32), nonce_reuse()])
    assert e["limiting_component"] == "W_nonce" and e["W_eff_bits"] == 0.0


def test_oracle_crt_reports_the_space_left_after_the_residues():
    c = oracle_crt([3, 7, 37], 65_357)
    assert "777" in c.detail  # product 3·7·37
    # remaining = log2(65357) − log2(777) ≈ 6.4 candidate bits, NOT the 10 bits the product covers
    assert c.bits == pytest.approx(6.4, abs=0.05) and c.unit == "candidate bits"


def test_oracle_crt_collapses_to_zero_when_the_product_exceeds_the_group_order():
    """The real Track D run pins 3·7·11·37·53 = 452 991 > n = 65 357, so nothing is left to search."""
    assert oracle_crt([3, 7, 11, 37, 53], 65_357).bits == 0.0


def test_oracle_crt_refuses_degenerate_inputs():
    for orders, n in (([], 65_357), ([1], 65_357), ([3, 7], 1)):
        with pytest.raises(ValueError):
            oracle_crt(orders, n)


def test_hnp_remaining_space_and_lattice_dimension():
    assert hnp(10, 8, 32).bits == 0.0  # 80 leaked bits > 32-bit key
    assert hnp(3, 8, 32).bits == 8.0
    assert "lattice dim 5" in hnp(3, 8, 32).detail


def test_verifier_bypass_needs_no_key_search():
    assert verifier_bypass().bits == 0.0


def test_pohlig_hellman_uses_largest_factor():
    assert pohlig_hellman(1 << 16, [3, 5, 17, 257]).bits == 4.0  # sqrt(257) ≈ 2^4


def test_track_table_has_seven_rows():
    rows = track_table()
    assert [r["track"] for r in rows] == list("ABCDEFG")
    assert all({"W_eff_bits", "limiting_component", "components"} <= set(r) for r in rows)


def test_every_row_states_its_measured_counterpart():
    """The report shows model numbers next to lab claims; a row without `measured` would let the two be
    read as the same thing."""
    rows = track_table()
    assert all(r["measured"].strip() for r in rows)
    # the rows whose model and measurement disagree say so, in words
    for track in "BDEF":
        row = next(r for r in rows if r["track"] == track)
        assert "⇒" in row["measured"], track
