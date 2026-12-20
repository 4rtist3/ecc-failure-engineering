"""Receiver/oracle ECDH trên P-256 THẬT (Track D, nhánh P-256 — mục 1.a.5).

Mô phỏng đúng receiver của backend (`services/backend/src/envelope/{p256,decrypt}.ts`):

- `p256Multiply` dùng công thức Jacobian chỉ với hệ số `a = -3`, KHÔNG dùng `b`. Vì vậy một điểm
  `(x, y)` bất kỳ được xử lý như điểm trên `E_{a,b'}` với `b' = y² - x³ - a·x` — đây chính là lỗi
  invalid-curve. Bản lỗi (`validate=False`) bỏ `isOnP256`; bản vá (`validate=True`) kiểm tra
  `is_on_curve` TRƯỚC khi nhân vô hướng (không có phép nhân nào chạy cho điểm không hợp lệ).
- Toạ độ ngoài miền: `coord()` của backend chỉ đòi đúng 32 byte và `p256Multiply` rút gọn mod p
  (`services/backend/src/envelope/{decrypt,p256}.ts`), nên bản lỗi xử lý toạ độ ≥ p như phần dư của
  nó — mô hình giữ đúng hành vi đó, không thêm một kiểm tra mà backend không có. Bản vá thì từ chối,
  vì `isOnP256` đòi `0 ≤ x, y < p`. (Corpus D4 mô tả receiver toy, nơi cả hai bản từ chối ở tầng giải mã.)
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

from lab.common.ec import Curve, Point, is_on_curve, mul
from lab.track_d.p256_curve import P256

#: giới hạn bộ nhớ điểm đã nhớ (khoá là đầu vào của kẻ tấn công — bản đồ không giới hạn là rò rỉ)
_CACHE_LIMIT = 64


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

    `scalar_ops` đếm phép nhân vô hướng THỰC SỰ chạy: d·P được nhớ theo điểm (xem `_shared_point`),
    còn kiểm tra on-curve của bản vá chạy lại ở MỌI truy vấn — nó chính là control, không được nhớ.
    Một giá trị đoán bằng 0 không được đếm: `mul(c, 0, P)` trả về điểm vô cực mà không nhân gì.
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
        # d·P chỉ phụ thuộc (d, P) nên được nhớ theo điểm (một lần tấn công hỏi CÙNG một điểm với
        # r-1 giá trị đoán). `scalar_ops` đếm phép nhân THỰC SỰ chạy: lần nhớ lại không được đếm.
        self._shared: dict[Point, Point | None] = {}

    def _shared_point(self, c: Curve, P: Point) -> Point | None:
        if P not in self._shared:
            if len(self._shared) >= _CACHE_LIMIT:
                self._shared.clear()
            self._shared[P] = mul(c, self._d, P)
            self.scalar_ops += 1
        return self._shared[P]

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
        shared = self._shared_point(c, P)
        probe = mul(c, guess, P)
        if guess != 0:
            # `mul(c, 0, P)` trả về điểm vô cực ngay mà không chạy một phép toán điểm nào: một giá trị
            # đoán bằng 0 không tốn phép nhân vô hướng nào, nên không được đếm (số phép nhân báo cáo
            # phải khớp công việc thật của receiver).
            self.scalar_ops += 1  # phép nhân của giá trị đoán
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
