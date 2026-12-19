"""Bộ quy tắc kiểm tra đầu vào cho X25519 (Master spec IV-D; Topic_14 Revised §6).

X25519 là phép nhân vô hướng trên đường cong **Montgomery** curve25519 ở dạng **x-only**
(`v² = u³ + 486662·u² + u` trên F_p, p = 2^255 - 19). Ladder chỉ làm việc với toạ độ u nên:

* **KHÔNG áp kiểm tra phương trình đường cong** (Weierstrass hay Montgomery) cho đầu vào u —
  một u nằm trên *twist* của curve25519 vẫn là đầu vào hợp lệ (thiết kế twist-secure, RFC 7748
  Phụ lục A.1 chọn cofactor curve 8 / twist 4).
* **KHÔNG kiểm tra bậc điểm / nhóm con** kiểu Weierstrass. Vì vậy module này tuyệt đối không
  dùng `is_on_curve`, `classify_point`, `point_order` của `lab/common/invalid_curve.py` — đó
  chính là điều Master spec IV-D yêu cầu ("X25519 cần quy tắc riêng, không áp nguyên kiểm tra
  phương trình Weierstrass").
* Thứ duy nhất được phép (và được khuyến nghị) là: chặn các u bậc thấp đã biết và **kiểm tra
  đầu ra toàn 0 bằng so sánh hằng số-thời-gian** (RFC 7748 §6.1: "Both MAY check, without
  leaking extra information about the value of K, whether K is the all-zero value and abort").

Bản này là **tham chiếu thuần Python** (không phụ thuộc fpylll/numpy), chỉ dùng cho lab và đối
chiếu. Ladder giữ cấu trúc hằng số-thời-gian (cùng chuỗi phép toán cho mọi scalar, `cswap`
bằng mask) nhưng số học bigint của CPython **không** constant-time — không dùng để đo timing
(xem ADR 0010) và không dùng cho production.

Quy ước mã hoá (RFC 7748 §5): u và scalar là chuỗi 32 byte little-endian; bit cao nhất của byte
cuối **phải được mask**; giá trị không chuẩn (u ≥ p) **phải được chấp nhận** và xử lý như đã
rút gọn modulo p.
"""

from __future__ import annotations

import hmac

__all__ = [
    "A",
    "A24",
    "BASE_U",
    "KEY_SIZE",
    "LOW_ORDER_U",
    "LOW_ORDER_U_ENCODED",
    "P",
    "REASONS",
    "REJECT_MESSAGE",
    "VERDICTS",
    "X25519Rejected",
    "clamp",
    "decode_u",
    "differential",
    "encode_u",
    "encode_u_raw",
    "is_all_zero",
    "shared_secret_legacy",
    "shared_secret_strict",
    "validate_u",
    "verdict_legacy",
    "verdict_strict",
    "x25519",
]

# --- Hằng số curve25519 (RFC 7748 §4.1) -------------------------------------------------------
P = 2**255 - 19
A = 486662
A24 = (A - 2) // 4  # = 121665
KEY_SIZE = 32
BASE_U = 9  # u-coordinate của điểm cơ sở

# 7 giá trị u bậc thấp chuẩn (điểm có bậc chia hết cofactor: bậc 1/2/4/8 trên curve, bậc 1/2/4
# trên twist). Ba giá trị cuối là dạng mã hoá không chuẩn: p-1, p (≡ 0 mod p) và p+1 (≡ 1 mod p).
LOW_ORDER_U: tuple[int, ...] = (
    0,
    1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
    P - 1,
    P,
    P + 1,
)
_LOW_ORDER_SET = frozenset(LOW_ORDER_U)

# Lý do mà `validate_u` được phép trả về — không có lớp "off_curve"/"invalid_subgroup" nào.
REASONS = ("ok", "wrong_length", "low_order")

# Bộ verdict theo Track G (docs/adr/0008-track-g-verifier-policy.md).
VERDICTS = ("accept", "reject", "error", "n_a")

# Mọi từ chối của phía strict dùng chung một thông điệp: không phân biệt sai độ dài / u bậc thấp
# / đầu ra toàn 0.
REJECT_MESSAGE = "x25519: peer public key rejected"


class X25519Rejected(ValueError):
    """Từ chối thống nhất của phía strict.

    Luôn mang đúng `REJECT_MESSAGE`; không có thuộc tính nào cho biết nguyên nhân (sai độ dài,
    u bậc thấp, hay đầu ra toàn 0) — tránh biến API thành oracle phân biệt.
    """


def encode_u_raw(x: int) -> bytes:
    """Mã hoá số nguyên 255 bit thành 32 byte little-endian, **không** rút gọn mod p.

    Dùng để dựng lại các u không chuẩn (p, p+1) trong blacklist; `encode_u` (có rút gọn) chỉ
    dùng cho đầu ra của ladder.
    """
    if not 0 <= x < 2**255:
        raise ValueError("u phải nằm trong [0, 2^255)")
    return x.to_bytes(KEY_SIZE, "little")


def encode_u(x: int) -> bytes:
    """Mã hoá phần tử trường (rút gọn mod p) thành 32 byte little-endian — đầu ra của ladder."""
    return (x % P).to_bytes(KEY_SIZE, "little")


def decode_u(b: bytes) -> int:
    """Giải mã u theo RFC 7748 §5: 32 byte little-endian, **mask bit cao nhất**.

    Chấp nhận giá trị không chuẩn (u ≥ p): hàm KHÔNG "validate theo trường" và không từ chối
    u ngoài [0, p). Việc rút gọn mod p là trách nhiệm của phép toán trường trong `x25519`.
    """
    if len(b) != KEY_SIZE:
        raise ValueError("u phải dài đúng 32 byte")
    return int.from_bytes(bytes(b), "little") & (2**255 - 1)


def clamp(k: bytes) -> int:
    """Giải mã scalar theo RFC 7748 §5 (decodeScalar25519): 3 bit thấp = 0, bit 255 = 0, bit 254 = 1."""
    if len(k) != KEY_SIZE:
        raise ValueError("scalar phải dài đúng 32 byte")
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    return int.from_bytes(kb, "little")


def _cswap(swap: int, x_2: int, x_3: int) -> tuple[int, int]:
    """Đổi chỗ có điều kiện bằng mask (RFC 7748 §5): `mask = 0 - swap`."""
    dummy = -swap & (x_2 ^ x_3)
    return x_2 ^ dummy, x_3 ^ dummy


def x25519(k: bytes, u: bytes) -> bytes:
    """X25519(k, u) — Montgomery ladder theo RFC 7748 §5, trả về 32 byte little-endian.

    Không kiểm tra đường cong, không kiểm tra bậc điểm: u trên twist vẫn được xử lý. Đầu vào u
    không chuẩn được xử lý như đã rút gọn mod p. Với u bậc thấp, kết quả là 32 byte 0.
    """
    x_1 = decode_u(u) % P
    scalar = clamp(k)
    x_2, z_2 = 1, 0
    x_3, z_3 = x_1, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (scalar >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % P
        aa = a * a % P
        b = (x_2 - z_2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x_3 + z_3) % P
        d = (x_3 - z_3) % P
        da = d * a % P
        cb = c * b % P
        x_3 = (da + cb) ** 2 % P
        z_3 = x_1 * (da - cb) ** 2 % P
        x_2 = aa * bb % P
        z_2 = e * (aa + A24 * e) % P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)
    # z_2 = 0 (đầu vào bậc thấp) ⇒ pow(0, p-2, p) = 0 ⇒ đầu ra toàn 0, đúng như RFC 7748 §6.1.
    return encode_u(x_2 * pow(z_2, P - 2, P) % P)


def is_all_zero(secret: bytes) -> bool:
    """Kiểm tra đầu ra toàn 0 bằng so sánh hằng số-thời-gian (`hmac.compare_digest`).

    RFC 7748 §6.1 cho phép kiểm tra này miễn là không rò thêm thông tin về K; cách tương đương
    được RFC nêu là OR-tích luỹ mọi byte rồi so với 0.
    """
    return hmac.compare_digest(bytes(secret), bytes(len(secret)))


def validate_u(b: bytes) -> tuple[bool, str]:
    """Kiểm tra u theo bộ quy tắc X25519, trả về `(ok, reason)`.

    `reason` ∈ {"ok", "wrong_length", "low_order"}. KHÔNG có lý do "off_curve"/"invalid_subgroup":
    X25519 không áp kiểm tra phương trình đường cong hay bậc điểm kiểu Weierstrass. Giá trị không
    chuẩn (u ≥ p, bit cao bật) được chấp nhận — chỉ bị mask và rút gọn mod p.

    Lưu ý: `reason` chỉ dùng cho chẩn đoán nội bộ/test; API nghiệp vụ phải dùng
    `shared_secret_strict` (thông điệp lỗi đồng nhất).
    """
    if len(b) != KEY_SIZE:
        return False, "wrong_length"
    if decode_u(b) in _LOW_ORDER_SET:
        return False, "low_order"
    return True, "ok"


def shared_secret_strict(k: bytes, u: bytes) -> bytes:
    """Thoả thuận khoá phía "đúng": chặn u bậc thấp **và** đầu ra toàn 0 (hằng số-thời-gian).

    Mọi từ chối (sai độ dài, u bậc thấp, đầu ra toàn 0) ném cùng `X25519Rejected` với cùng
    `REJECT_MESSAGE`.
    """
    ok, _ = validate_u(u)
    if not ok:
        raise X25519Rejected(REJECT_MESSAGE)
    secret = x25519(k, u)
    if is_all_zero(secret):
        raise X25519Rejected(REJECT_MESSAGE)
    return secret


def shared_secret_legacy(k: bytes, u: bytes) -> bytes:
    """Thoả thuận khoá phía "lỗi": **không kiểm tra gì**, chỉ chạy ladder.

    Với u bậc thấp, hàm trả về 32 byte 0 — đây chính là hành vi mà RFC 7748 §6.1 cho phép chặn
    bằng kiểm tra all-zero, và là phía đối chứng cho adapter vi phân kiểu Track G.
    """
    return x25519(k, u)


def verdict_strict(k: bytes, u: bytes) -> str:
    """Verdict Track G cho phía strict: `accept` | `reject` (từ chối đồng nhất) | `error`."""
    try:
        shared_secret_strict(k, u)
        return "accept"
    except X25519Rejected:
        return "reject"
    except Exception:
        return "error"


def verdict_legacy(k: bytes, u: bytes) -> str:
    """Verdict Track G cho phía legacy: `accept` (kể cả khi secret toàn 0) | `error`.

    Crash/sai định dạng ở phía không kiểm tra là `error`, **không** phải reject an toàn
    (docs/adr/0008-track-g-verifier-policy.md).
    """
    try:
        shared_secret_legacy(k, u)
        return "accept"
    except Exception:
        return "error"


def differential(k: bytes, u: bytes) -> dict[str, object]:
    """Kết quả so sánh strict vs legacy cho một cặp (k, u) — dùng cho bảng thí nghiệm.

    Cả hai phía chạy CÙNG một ladder trên cùng (k, u), nên ở đây nó chỉ chạy MỘT lần: verdict
    strict được suy ra từ `validate_u` và kết quả của phía legacy. Ngữ nghĩa giữ nguyên — strict
    từ chối u không hợp lệ mà không chạy ladder, còn ladder hỏng là `error` ở cả hai phía; test
    `test_differential_agrees_with_the_reference_verdicts` chứng minh hai đường cho cùng kết quả.
    """
    ok, reason = validate_u(u)
    try:
        secret = shared_secret_legacy(k, u)
        legacy_all_zero: bool | None = is_all_zero(secret)
        legacy = "accept"
    except Exception:
        legacy_all_zero = None
        legacy = "error"
    if not ok:
        strict = "reject"     # strict chặn u sai độ dài / bậc thấp trước khi chạy ladder
    elif legacy_all_zero is None:
        strict = "error"      # ladder hỏng: phía strict hỏng y hệt (cùng hàm, cùng đầu vào)
    else:
        strict = "reject" if legacy_all_zero else "accept"
    return {
        "validate_u": reason,
        "strict": strict,
        "legacy": legacy,
        "legacy_all_zero": legacy_all_zero,
    }


LOW_ORDER_U_ENCODED: tuple[bytes, ...] = tuple(encode_u_raw(v) for v in LOW_ORDER_U)

# Scalar cố định dùng cho bảng thí nghiệm (khoá riêng của Alice, RFC 7748 §6.1) — mọi scalar
# clamp đều cho cùng kết quả với u bậc thấp (test kiểm bằng scalar ngẫu nhiên).
_DEMO_SCALAR = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")


def main() -> None:
    """In bảng đo cho docs/experiments/x25519.md (chạy: `python -m lab.common.x25519_rules`)."""
    rows: list[tuple[str, int, bytes]] = [
        (f"low[{i}]", v, e) for i, (v, e) in enumerate(zip(LOW_ORDER_U, LOW_ORDER_U_ENCODED))
    ]
    rows.append(("control u=2", 2, encode_u_raw(2)))
    rows.append(("control u=p-2", P - 2, encode_u_raw(P - 2)))
    rows.append(("control u=9 (base)", BASE_U, encode_u_raw(BASE_U)))
    rows.append(("mask 2^255 -> 0", 2**255, (2**255).to_bytes(KEY_SIZE, "little")))
    print("| u (decimal) | u (hex, 32 byte LE) | validate_u | strict | legacy | legacy all-zero |")
    print("|---|---|---|---|---|---|")
    for label, value, enc in rows:
        d = differential(_DEMO_SCALAR, enc)
        print(
            f"| {label}: {value} | {enc.hex()} | {d['validate_u']} | {d['strict']} | "
            f"{d['legacy']} | {d['legacy_all_zero']} |"
        )


if __name__ == "__main__":  # pragma: no cover - tiện ích in bảng thí nghiệm
    main()
