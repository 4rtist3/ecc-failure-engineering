"""Receiver/oracle ECDH trên P-256 THẬT (Track D, nhánh P-256 — mục 1.a.5).

Mô phỏng đúng receiver của backend (`services/backend/src/envelope/{p256,decrypt}.ts`):

- `p256Multiply` dùng công thức Jacobian chỉ với hệ số `a = -3`, KHÔNG dùng `b`. Vì vậy một điểm
  `(x, y)` bất kỳ được xử lý như điểm trên `E_{a,b'}` với `b' = y² - x³ - a·x` — đây chính là lỗi
  invalid-curve. Bản lỗi (`validate=False`) bỏ `isOnP256`; bản vá (`validate=True`) kiểm tra
  `is_on_curve` TRƯỚC khi nhân vô hướng (không có phép nhân nào chạy cho điểm không hợp lệ).
- `p256EcdhX` chỉ trả về TOẠ ĐỘ x (khoá Z của RFC 7518), và điểm vô cực được mã hoá thành 32 byte 0.
  Oracle thật là accept/reject của tag A256GCM trên `Z`, nên `x_only=True` so sánh đúng giá trị đó:
  cả `d` và `-d` (mod r) đều accept ⇒ mơ hồ ±d. Quy ước "vô cực = 0" được mô phỏng nguyên vẹn, nên
  một điểm có x = 0 có thể sinh thêm nhánh giả `g ≡ 0 (mod r)` khi `d ≡ ±1 (mod r)` (lý do
  `p256_points` tránh điểm x = 0).

Đây là receiver do repo tự viết (số học affine trong `lab/common/ec.py`), KHÔNG phải thư viện sản
xuất và KHÔNG phải `services/backend` chạy thật; xem docs/adr/0014-track-d-real-p256-crt.md.

Khoá `d` là bí mật: `query` chỉ trả bool, `__repr__`/`metrics()` không chứa `d`.
"""

from __future__ import annotations

from lab.common.curves import load_d1
from lab.common.ec import Curve, Point, is_on_curve, mul

P256: Curve = load_d1()["P-256"]


def arith_curve(b_prime: int) -> Curve:
    """Đường cong mang b' của điểm — phép cộng chỉ dùng p và a nên b' không đổi công thức."""
    return Curve(f"arith-b{b_prime}", P256.p, P256.a, b_prime, (0, 0), 0, 1)


def x_only_key(pt: Point) -> int:
    """Giá trị Z mà `p256EcdhX` trả về: toạ độ x, còn điểm vô cực là 32 byte 0 ⇒ 0."""
    return 0 if pt is None else pt[0]


class P256EcdhOracle:
    """Receiver ECDH tĩnh trên P-256: `query(P, guess)` chỉ trả accept/reject.

    - `validate=True`  — bản vá (SEC-C01 bật): từ chối điểm không nằm trên P-256 TRƯỚC mọi phép nhân.
    - `validate=False` — bản lỗi (profile `D_missing_validation`): nhân vô hướng trên đường cong của điểm.
    - `x_only=True`    — receiver x-only như backend thật ⇒ mơ hồ ±d; mặc định so sánh cả điểm.
    """

    def __init__(self, d: int, *, validate: bool, x_only: bool = False) -> None:
        if not isinstance(d, int) or d <= 0:
            raise ValueError("receiver scalar must be a positive integer (p256Multiply ném RangeError)")
        self._d = d
        self._validate = validate
        self._x_only = x_only
        # instrumentation (không chứa bí mật): chứng minh bản vá không nhân vô hướng điểm invalid
        self.queries = 0
        self.scalar_ops = 0

    def query(self, P: Point, guess: int) -> bool:
        self.queries += 1
        if P is None:
            # JWK `epk` luôn có đủ hai toạ độ 32 byte nên điểm vô cực không phải đầu vào hợp lệ của
            # receiver (kể cả bản lỗi): từ chối ở mức giao thức, không phải kiểm soát on-curve.
            return False
        if self._validate:
            if not self._accepts_point(P):
                return False  # SEC-C01: không có phép nhân vô hướng nào chạy cho điểm này
            c = P256
        else:
            x, y = P
            c = arith_curve((y * y - x * x * x - P256.a * x) % P256.p)
        self.scalar_ops += 2
        shared, probe = mul(c, self._d, P), mul(c, guess, P)
        if self._x_only:
            return x_only_key(shared) == x_only_key(probe)
        return shared == probe

    @staticmethod
    def _accepts_point(P: Point) -> bool:
        """`isOnP256` của backend: 0 ≤ x, y < p và y² ≡ x³ - 3x + b (mod p)."""
        return P is not None and is_on_curve(P256, P)

    def metrics(self) -> dict:
        """Số liệu công khai của receiver — không chứa `d`."""
        return {
            "curve": P256.name,
            "validate": self._validate,
            "x_only": self._x_only,
            "queries": self.queries,
            "scalar_ops": self.scalar_ops,
        }

    def __repr__(self) -> str:
        return f"P256EcdhOracle(curve={P256.name}, validate={self._validate}, x_only={self._x_only})"


def honest_shared(d: int, P_valid: Point) -> Point:
    """Điểm chung ECDH hợp lệ trên P-256 (đường đi không lỗi)."""
    return mul(P256, d, P_valid)
