"""Task 7 — Track E E06: fixed signer (deterministic nonce) re-test."""

import hashlib

from lab.common.curves import load_d1
from lab.common.ecdsa import rfc6979_k, sign, verify
from lab.track_e.experiments.fixed.run_fixed import deterministic_signatures, retest

C = load_d1()["toy32"]


def test_deterministic_signatures_verify():
    d, Q, sigs = deterministic_signatures(C, 10, seed=1)
    for h, r, s in sigs:
        assert verify(C, Q, h, r, s)


def test_fixed_signer_not_recovered_under_assumed_bias():
    out = retest(count=30, zero_msb_bits=8)
    assert out["outcome"] in {"not_recovered", "inconclusive"}
    assert out["note"] == "no_recovery_with_false_bound"


def test_fix_does_not_rescue_already_leaked_key():
    """MEASURED, not asserted: the SAME key, re-signed with the old biased generator, is still recovered.

    `retest` replays the attack on those old signatures and reports the outcome; it does not return a constant.
    """
    out = retest(count=30, zero_msb_bits=8)
    assert out["old_key_still_exposed"] is True  # vá nonce chỉ chặn rò tương lai


# RFC 6979 Appendix A.2.5 (ECDSA, 256 bits, NIST P-256), message "sample", SHA-256.
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
_P256_K = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
_P256_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
_P256_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8


def test_rfc6979_k_matches_rfc_vectors():
    z = int.from_bytes(hashlib.sha256(b"sample").digest(), "big")  # 256-bit hash = qlen, no truncation
    assert rfc6979_k(_P256_X, z, _P256_N, hashlib.sha256) == _P256_K


def test_rfc6979_sign_matches_rfc_r_s():
    c = load_d1()["P-256"]
    z = int.from_bytes(hashlib.sha256(b"sample").digest(), "big")
    assert sign(c, _P256_X, z, rfc6979_k(_P256_X, z, c.n, hashlib.sha256)) == (_P256_R, _P256_S)


def test_patched_signer_is_deterministic_and_uses_rfc6979():
    a = deterministic_signatures(C, 5, seed=1)
    b = deterministic_signatures(C, 5, seed=1)
    assert a == b
    d, _Q, sigs = a
    for h, r, s in sigs:
        assert sign(C, d, h, rfc6979_k(d, h, C.n, hashlib.sha256)) == (r, s)
