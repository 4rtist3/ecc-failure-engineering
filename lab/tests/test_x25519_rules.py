"""Bộ quy tắc X25519 (Master spec IV-D) — kiểm thử.

Nguyên tắc của spec (Topic_14 Revised §6): X25519 là Montgomery x-only, twist-secure; chỉ được
chặn u bậc thấp và kiểm tra đầu ra toàn 0 hằng số-thời-gian (RFC 7748 §6.1) — **không** áp kiểm
tra phương trình đường cong hay bậc điểm kiểu Weierstrass.

Vector kiểm thử lấy từ RFC 7748 §5.2 (hai vector tường minh + vector lặp) và §6.1 (vector
Diffie-Hellman); đối chiếu thêm với `cryptography.hazmat.primitives.asymmetric.x25519` có sẵn
trong image lab.
"""

import ast
import random
import secrets
from pathlib import Path

import pytest

from lab.common import x25519_rules as rules
from lab.common.x25519_rules import (
    LOW_ORDER_U,
    LOW_ORDER_U_ENCODED,
    P,
    REASONS,
    REJECT_MESSAGE,
    VERDICTS,
    X25519Rejected,
    clamp,
    decode_u,
    differential,
    encode_u_raw,
    is_all_zero,
    shared_secret_legacy,
    shared_secret_strict,
    validate_u,
    verdict_legacy,
    verdict_strict,
    x25519,
)

# --- Vector RFC 7748 §5.2 (X25519) ------------------------------------------------------------
RFC_5_2 = (
    (
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ),
    (
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ),
)
RFC_5_2_ITERATED_SEED = "0900000000000000000000000000000000000000000000000000000000000000"
RFC_5_2_AFTER_1 = "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
RFC_5_2_AFTER_1000 = "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"

# --- Vector RFC 7748 §6.1 (Diffie-Hellman trên curve25519) --------------------------------------
RFC_6_1_A = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
RFC_6_1_B = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
RFC_6_1_KA = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
RFC_6_1_KB = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
RFC_6_1_K = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

# Seed cố định để 20 cặp (k, u) "ngẫu nhiên" tái lập được; giá trị vẫn là ngẫu nhiên theo PRNG.
CROSSCHECK_SEED = 20261218
CROSSCHECK_PAIRS = 20


def _cryptography_exchange(k: bytes, u: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    return X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))


def _on_curve25519(u: int) -> bool:
    """True nếu tồn tại v với v² = u³ + 486662·u² + u (mod p), tức u nằm trên curve25519."""
    rhs = (u * u * u + rules.A * u * u + u) % P
    return rhs == 0 or pow(rhs, (P - 1) // 2, P) == 1


# --- Vector RFC -------------------------------------------------------------------------------


@pytest.mark.parametrize("scalar_hex,u_hex,expected_hex", RFC_5_2)
def test_rfc7748_section_5_2_vectors(scalar_hex, u_hex, expected_hex):
    out = x25519(bytes.fromhex(scalar_hex), bytes.fromhex(u_hex))
    assert out.hex() == expected_hex
    # Đối chiếu cùng vector với thư viện chuẩn trong image.
    assert _cryptography_exchange(bytes.fromhex(scalar_hex), bytes.fromhex(u_hex)) == out


def test_rfc7748_section_5_2_iterated_vectors():
    k = u = bytes.fromhex(RFC_5_2_ITERATED_SEED)
    for i in range(1, 1001):
        k, u = x25519(k, u), k
        if i == 1:
            assert k.hex() == RFC_5_2_AFTER_1
    assert k.hex() == RFC_5_2_AFTER_1000


def test_rfc7748_section_6_1_diffie_hellman_vector():
    a, b = bytes.fromhex(RFC_6_1_A), bytes.fromhex(RFC_6_1_B)
    base = encode_u_raw(9)
    k_a, k_b = x25519(a, base), x25519(b, base)
    assert k_a.hex() == RFC_6_1_KA
    assert k_b.hex() == RFC_6_1_KB
    assert x25519(a, k_b).hex() == RFC_6_1_K
    assert x25519(b, k_a).hex() == RFC_6_1_K


# --- u bậc thấp và kiểm tra all-zero -----------------------------------------------------------


def test_seven_low_order_u_give_all_zero_secret():
    assert len(LOW_ORDER_U) == 7 and len(set(LOW_ORDER_U)) == 7
    for u in LOW_ORDER_U_ENCODED:
        assert len(u) == 32
        for _ in range(3):  # scalar clamp ngẫu nhiên (mọi scalar clamp đều là bội của 8)
            secret = x25519(secrets.token_bytes(32), u)
            assert len(secret) == 32
            assert is_all_zero(secret), f"u bậc thấp {u.hex()} không cho đầu ra toàn 0"


def test_controls_u2_and_p_minus_2_are_not_all_zero():
    for value in (2, P - 2):
        secret = x25519(secrets.token_bytes(32), encode_u_raw(value))
        assert not is_all_zero(secret)


def test_low_order_blacklist_matches_all_zero_set():
    """Trong miền quét, đầu ra toàn 0 xảy ra đúng và chỉ đúng tại các u bậc thấp đã blacklist."""
    k = secrets.token_bytes(32)
    low = set(LOW_ORDER_U)
    for u in range(0, 300):
        assert is_all_zero(x25519(k, encode_u_raw(u))) == (u in low)
    # Toàn bộ các mã hoá không chuẩn sau khi mask: p .. 2^255-1 (p + 0 .. p + 18).
    for d in range(0, 19):
        value = P + d
        assert is_all_zero(x25519(k, encode_u_raw(value))) == (value in low)


# --- Mã hoá: mask bit cao, chấp nhận u không chuẩn ---------------------------------------------


def test_high_bit_is_masked_not_rejected():
    k = secrets.token_bytes(32)
    u9 = encode_u_raw(9)
    u9_high = (9 | 2**255).to_bytes(32, "little")
    assert decode_u(u9_high) == 9  # bit cao bị mask, không phải lỗi định dạng
    assert x25519(k, u9_high) == x25519(k, u9)
    assert validate_u(u9_high) == (True, "ok")


def test_u_equal_2_pow_255_masks_to_zero_and_is_low_order():
    k = secrets.token_bytes(32)
    u = (2**255).to_bytes(32, "little")  # 32 byte hợp lệ, chỉ có bit cao bật
    assert decode_u(u) == 0  # giá trị rút gọn sau mask
    assert validate_u(u) == (False, "low_order")
    assert verdict_strict(k, u) == "reject"
    assert is_all_zero(shared_secret_legacy(k, u))


def test_non_canonical_u_above_p_is_processed_mod_p():
    k = secrets.token_bytes(32)
    u9 = encode_u_raw(9)
    non_canonical = encode_u_raw(P + 9)  # u >= p: RFC 7748 §5 bắt buộc chấp nhận
    assert decode_u(non_canonical) == P + 9
    assert validate_u(non_canonical) == (True, "ok")
    assert x25519(k, non_canonical) == x25519(k, u9)
    assert shared_secret_strict(k, non_canonical) == x25519(k, u9)


# --- validate_u --------------------------------------------------------------------------------


def test_validate_u_rejects_exactly_the_seven_low_order_values():
    for value, enc in zip(LOW_ORDER_U, LOW_ORDER_U_ENCODED):
        assert decode_u(enc) == value
        assert validate_u(enc) == (False, "low_order")
    # Đối chứng: các u khác (kể cả không chuẩn / có bit cao) đều được chấp nhận.
    accepted = [
        encode_u_raw(2),
        encode_u_raw(P - 2),
        encode_u_raw(9),
        encode_u_raw(P + 9),
        (9 | 2**255).to_bytes(32, "little"),
        secrets.token_bytes(32),
    ]
    for enc in accepted:
        assert validate_u(enc) == (True, "ok")


def test_validate_u_rejects_wrong_length():
    for bad in (b"", b"\x09" * 31, b"\x09" * 33):
        assert validate_u(bad) == (False, "wrong_length")


def test_validate_u_reasons_have_no_weierstrass_classes():
    assert REASONS == ("ok", "wrong_length", "low_order")
    for enc in (*LOW_ORDER_U_ENCODED, encode_u_raw(2), b"\x09" * 31):
        assert validate_u(enc)[1] in REASONS


# --- Phía strict / legacy và bộ verdict Track G ------------------------------------------------


def test_strict_rejects_low_order_and_legacy_returns_zero_bytes():
    k = secrets.token_bytes(32)
    for enc in LOW_ORDER_U_ENCODED:
        with pytest.raises(X25519Rejected):
            shared_secret_strict(k, enc)
        legacy = shared_secret_legacy(k, enc)
        assert legacy == bytes(32)
        assert verdict_strict(k, enc) == "reject"
        assert verdict_legacy(k, enc) == "accept"


def test_strict_accepts_honest_path():
    k = secrets.token_bytes(32)
    u = encode_u_raw(9)
    assert shared_secret_strict(k, u) == x25519(k, u)
    assert verdict_strict(k, u) == "accept"
    assert verdict_legacy(k, u) == "accept"


def test_strict_rejection_is_uniform():
    k = secrets.token_bytes(32)
    cases = [b"\x09" * 31, *LOW_ORDER_U_ENCODED]
    messages = set()
    for enc in cases:
        with pytest.raises(X25519Rejected) as excinfo:
            shared_secret_strict(k, enc)
        assert type(excinfo.value) is X25519Rejected
        assert excinfo.value.args == (REJECT_MESSAGE,)
        messages.add(str(excinfo.value))
    assert messages == {REJECT_MESSAGE}


def test_all_zero_layer_rejects_zero_output_outside_blacklist(monkeypatch):
    """Lớp all-zero là lớp độc lập thứ hai: kể cả khi u không nằm trong blacklist."""
    k = secrets.token_bytes(32)
    u = encode_u_raw(9)
    assert validate_u(u) == (True, "ok")
    monkeypatch.setattr(rules, "x25519", lambda _k, _u: bytes(32))
    with pytest.raises(X25519Rejected):
        shared_secret_strict(k, u)


def test_legacy_wrong_length_is_error_not_reject():
    k = secrets.token_bytes(32)
    bad = b"\x09" * 31
    assert verdict_strict(k, bad) == "reject"
    assert verdict_legacy(k, bad) == "error"  # crash/sai định dạng không phải reject an toàn
    for verdict in (verdict_strict(k, bad), verdict_legacy(k, bad)):
        assert verdict in VERDICTS


def test_is_all_zero_uses_constant_time_compare():
    assert is_all_zero(bytes(32)) and is_all_zero(b"")
    assert not is_all_zero(bytes(31) + b"\x01")
    assert not is_all_zero(b"\x00" * 31 + b"\x80")
    # So sánh hằng số-thời-gian: hàm phải gọi hmac.compare_digest (không dùng ==).
    fn = next(
        n
        for n in ast.parse(Path(rules.__file__).read_text()).body
        if isinstance(n, ast.FunctionDef) and n.name == "is_all_zero"
    )
    called = {
        node.attr
        for node in ast.walk(fn)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
    }
    assert "compare_digest" in called


# --- Đối chiếu với thư viện chuẩn ---------------------------------------------------------------


def test_random_pairs_match_cryptography():
    rng = random.Random(CROSSCHECK_SEED)
    for _ in range(CROSSCHECK_PAIRS):
        k, u = rng.randbytes(32), rng.randbytes(32)
        assert x25519(k, u) == _cryptography_exchange(k, u)


def test_cryptography_never_returns_nonzero_secret_for_low_order_u():
    """pyca/cryptography không bao giờ trả về secret khác 0 cho u bậc thấp.

    Trên image lab (cryptography 50.0.2) hành vi đo được là `ValueError("Error computing shared
    key.")`; test chỉ khẳng định bất biến bền vững theo phiên bản (raise hoặc trả về toàn 0).
    """
    k = secrets.token_bytes(32)
    for enc in LOW_ORDER_U_ENCODED:
        try:
            out = _cryptography_exchange(k, enc)
        except ValueError:
            continue
        assert is_all_zero(out)


# --- KHÔNG áp kiểm tra Weierstrass --------------------------------------------------------------


def test_module_does_not_use_weierstrass_helpers():
    source = Path(rules.__file__).read_text()
    tree = ast.parse(source)
    forbidden_modules = {
        "lab.common.ec",
        "lab.common.curves",
        "lab.common.invalid_curve",
        "lab.common.secp256k1",
    }
    forbidden_names = {"is_on_curve", "classify_point", "point_order", "small_order_points"}

    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert not {m for m in imported if m in forbidden_modules}, imported

    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not (used & forbidden_names), used & forbidden_names


def test_off_curve_u_is_still_accepted():
    """u nằm trên *twist* (không có điểm nào trên curve25519) vẫn hợp lệ với X25519."""
    k = secrets.token_bytes(32)
    twist_u = [u for u in range(2, 40) if not _on_curve25519(u)]
    assert twist_u, "phải tìm được u không nằm trên curve25519"
    for value in twist_u[:5]:
        enc = encode_u_raw(value)
        assert not _on_curve25519(value)  # một phép kiểm tra đường cong kiểu Weierstrass sẽ từ chối
        assert validate_u(enc) == (True, "ok")
        secret = shared_secret_strict(k, enc)
        assert not is_all_zero(secret)


def test_clamp_matches_rfc7748_decode_scalar():
    k = bytes(range(32))
    s = clamp(k)
    assert s % 8 == 0
    assert s >> 255 == 0
    assert (s >> 254) & 1 == 1
    assert s == int.from_bytes(bytes([k[0] & 248]) + k[1:31] + bytes([(k[31] & 127) | 64]), "little")


def test_differential_agrees_with_the_reference_verdicts():
    """`differential` derives both verdicts from ONE ladder run; the two reference policy functions
    each run their own, and the fast path must agree with them on every input the module can meet."""
    k = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    us = [*LOW_ORDER_U_ENCODED, encode_u_raw(2), encode_u_raw(P - 2), encode_u_raw(9),
          b"", b"\x09" * 31, b"\x09" * 33]
    for u in us:
        d = differential(k, u)
        assert d["validate_u"] == validate_u(u)[1], u.hex()
        assert d["strict"] == verdict_strict(k, u), u.hex()
        assert d["legacy"] == verdict_legacy(k, u), u.hex()
        assert d["legacy_all_zero"] is (is_all_zero(shared_secret_legacy(k, u))
                                        if d["legacy"] == "accept" else None), u.hex()
