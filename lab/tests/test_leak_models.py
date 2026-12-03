"""Track E+ — MSB-known / LSB-known / known-window leak models recover the key."""

from lab.common.curves import load_d1
from lab.track_e.leak_models import (
    recover_lsb_known,
    recover_msb_known,
    recover_window,
    sign_lsb_known,
    sign_msb_known,
    sign_window,
)


def test_msb_known_recovers_toy():
    c = load_d1()["toy32"]
    d, Q, sigs, meta = sign_msb_known(c, 8, known_bits=24, seed=5)  # 8 unknown bits
    found, _ = recover_msb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])
    assert found == d


def test_msb_known_recovers_secp256k1():
    c = load_d1()["secp256k1"]
    d, Q, sigs, meta = sign_msb_known(c, 10, known_bits=248, seed=5)  # 8 unknown bits
    found, _ = recover_msb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])
    assert found == d


def test_lsb_known_recovers_secp256k1():
    c = load_d1()["secp256k1"]
    d, Q, sigs, meta = sign_lsb_known(c, 10, known_bits=248, seed=9)  # 8 unknown (high) bits
    found, _ = recover_lsb_known(c, Q, sigs, meta["known_vals"], meta["known_bits"])
    assert found == d


def test_window_recovers():
    c = load_d1()["secp256k1"]
    d, Q, sigs, meta = sign_window(c, 12, high_bits=124, low_bits=124, seed=1)  # 8 unknown middle
    found, _ = recover_window(c, Q, sigs, meta["high_vals"], meta["high_bits"],
                              meta["low_vals"], meta["low_bits"])
    assert found == d


def test_lsb_wrong_known_fails():
    c = load_d1()["secp256k1"]
    d, Q, sigs, meta = sign_lsb_known(c, 10, known_bits=248, seed=9)
    bad = list(meta["known_vals"]); bad[0] = (bad[0] + 1) % (1 << meta["known_bits"])
    found, _ = recover_lsb_known(c, Q, sigs, bad, meta["known_bits"])
    assert found != d
