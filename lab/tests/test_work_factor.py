"""W_eff model: min-selection, CRT product, HNP candidate space, verifier bypass."""

from lab.work_factor import (
    ecdlp_generic, effective, hnp, nonce_reuse, oracle_crt, pohlig_hellman, timing,
    track_table, verifier_bypass,
)


def test_effective_picks_minimum_component():
    e = effective([ecdlp_generic(1 << 32), nonce_reuse()])
    assert e["limiting_component"] == "W_nonce" and e["W_eff_bits"] == 0.0


def test_oracle_crt_is_product_of_residues():
    c = oracle_crt([3, 7, 37])
    assert c.bits == 10.0 and "777" in c.detail  # product 777 → 10-bit candidate space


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
