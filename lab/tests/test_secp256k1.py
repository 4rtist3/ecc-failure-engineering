"""Task 8 — secp256k1 ECDSA verify / ecrecover / low-s (pure Python)."""

from lab.common.ec import mul
from lab.common.secp256k1 import CURVE, ecrecover, is_low_s, sign, verify

D = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
Z = 0x00AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899 % CURVE.n
K = 0x0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F00 % CURVE.n


def test_sign_verify_roundtrip():
    Q = mul(CURVE, D, CURVE.G)
    r, s = sign(D, Z, K)
    assert verify(Q, Z, r, s) is True


def test_verify_rejects_tampered_hash():
    Q = mul(CURVE, D, CURVE.G)
    r, s = sign(D, Z, K)
    assert verify(Q, Z ^ 1, r, s) is False


def test_verify_rejects_out_of_range_s():
    Q = mul(CURVE, D, CURVE.G)
    r, s = sign(D, Z, K)
    assert verify(Q, Z, r, 0) is False
    assert verify(Q, Z, r, CURVE.n) is False


def test_ecrecover_returns_signer():
    Q = mul(CURVE, D, CURVE.G)
    r, s, v = sign(D, Z, K, recovery=True)
    assert ecrecover(Z, r, s, v) == Q


def test_low_s_and_malleability_twin():
    Q = mul(CURVE, D, CURVE.G)
    r, s = sign(D, Z, K)
    s2 = CURVE.n - s
    assert is_low_s(min(s, s2)) and not is_low_s(max(s, s2))
    assert verify(Q, Z, r, s2) is True
