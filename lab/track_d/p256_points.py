"""Điểm bậc nhỏ trên các đường cong invalid THẬT cùng trường p của P-256 (Track D, nhánh P-256).

Receiver P-256 của backend (services/backend/src/envelope/p256.ts) nhân vô hướng bằng công thức
Jacobian chỉ dùng hệ số `a = -3`, không dùng `b`. Vì vậy một điểm (x, y) bất kỳ sẽ được xử lý như
điểm trên đường cong `E_{a,b'}` với `b' = y² - x³ - a·x`. Nếu `E_{a,b'}` có điểm bậc r nhỏ thì oracle
accept/reject rò `d mod r`; CRT trên nhiều số nguyên tố cho từng bit của khoá.

Hai nguồn điểm bậc nhỏ (cả hai đều THẬT, cùng trường p, cùng a = -3):

1. **Đường cong có bậc đã biết** (cofactor clearing, tất định, rẻ):
   - `b' = 0`  → `y² = x³ - 3x`, j = 1728; p ≡ 3 (mod 4) nên đường cong siêu kỳ dị ⇒ `#E = p + 1`.
   - `b' = -b` → chính là quadratic twist của P-256 (d = -1 là phi dư vì p ≡ 3 mod 4) ⇒
     `#E = 2(p+1) - n`. Lưu ý: twist CÙNG hệ số a = -3 nên dùng được trực tiếp cho receiver.
   Kiểm chứng: `(p+1)·Q = O` và `(2(p+1)-n)·Q = O` với Q ngẫu nhiên (xem `verify_known_orders`).

2. **Tìm kiếm bằng đa thức chia** (division polynomials) cho các số nguyên tố không chia bậc hai đường
   cong trên: cố định `x0`, điều kiện `r·P = O` trở thành `psi_r(x0; a, Y - c) = 0` với `Y = y²`,
   `c = x0³ + a·x0` — một đa thức bậc `(r²-1)/6` theo Y; nghiệm trong F_p mà là thặng dư bậc hai cho
   `P = (x0, sqrt(Y))` bậc r trên `E_{a,b'}`.

GHI CHÚ TRUNG THỰC (đã đo, xem test `test_naive_random_search_finds_nothing`): cách "chọn ngẫu nhiên
(b', x, y) rồi thử r·P = O" KHÔNG khả thi — xác suất thành công mỗi phép thử là ≈ O(1)/p (≈ 2^-256),
không phải 1/r²: với mỗi b' cố định, xác suất một điểm ngẫu nhiên rơi vào phần r-torsion là ≈ r/#E ≈ r/p,
và xác suất r | #E_{a,b'} là ≈ 1/r. Vì vậy ở đây dùng đa thức chia, và kết quả được CACHE vào
`p256_small_order_points.json` để không phải dò lại.

File cache chỉ chứa tham số công khai (điểm trên đường cong công khai, b', bậc, cách tìm) — KHÔNG có
bí mật nào (khoá `d` của receiver không bao giờ xuất hiện ở đây).
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from lab.common.curves import load_d1
from lab.common.ec import Curve, Point, mul

P256: Curve = load_d1()["P-256"]
CACHE_PATH = Path(__file__).resolve().parent / "p256_small_order_points.json"

# Các bậc nguyên tố cần cho CRT: mỗi bậc r tốn đúng r truy vấn oracle và cho log2(r) bit.
# Bậc 2 là điểm (x, 0) với b' bất kỳ (x ≠ 0); 3, 5, 13, 179 trên twist; 7 trên E_{a,0};
# phần còn lại (11, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61) bằng đa thức chia.
DEFAULT_ORDERS: tuple[int, ...] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 179)

# b' của hai đường cong có bậc đã biết (cùng p, cùng a = -3).
B_SUPERSINGULAR = 0
B_TWIST = (-P256.b) % P256.p


def arith_curve(b_prime: int) -> Curve:
    """Đường cong mang b' của điểm; phép cộng chỉ dùng p và a nên b' không ảnh hưởng công thức."""
    return Curve(f"invalid-b{b_prime}", P256.p, P256.a, b_prime, (0, 0), 0, 1)


def known_order_curves() -> list[dict]:
    """Hai đường cong trong họ E_{a,b'} mà bậc nhóm tính được tường minh."""
    return [
        {
            "name": "E_{a,0} (j=1728, siêu kỳ dị vì p ≡ 3 mod 4)",
            "b_prime": B_SUPERSINGULAR,
            "order": P256.p + 1,
            "provenance": "#E = p + 1 (trace 0); kiểm chứng bằng (p+1)·Q = O với Q ngẫu nhiên",
        },
        {
            "name": "E_{a,-b} (quadratic twist của P-256, d = -1)",
            "b_prime": B_TWIST,
            "order": 2 * (P256.p + 1) - P256.n,
            "provenance": "#E = 2(p+1) - n; kiểm chứng bằng (2(p+1)-n)·Q = O với Q ngẫu nhiên",
        },
    ]


def verify_known_orders(rng: random.Random) -> list[dict]:
    """Kiểm chứng bậc của hai đường cong đã biết bằng phép nhân vô hướng trên điểm ngẫu nhiên."""
    out = []
    for kc in known_order_curves():
        c = arith_curve(kc["b_prime"])
        Q = random_point(kc["b_prime"], rng)
        out.append({
            "name": kc["name"],
            "order": str(kc["order"]),
            "order_times_Q_is_infinity": mul(c, kc["order"], Q) is None,
            "order_bits": kc["order"].bit_length(),
        })
    return out


def sqrt_mod(v: int) -> int | None:
    """Căn bậc hai mod p (p ≡ 3 mod 4)."""
    p = P256.p
    r = pow(v % p, (p + 1) // 4, p)
    return r if (r * r) % p == v % p else None


def random_point(b_prime: int, rng: random.Random) -> Point:
    """Một điểm ngẫu nhiên trên E_{a,b'}."""
    p = P256.p
    while True:
        x = rng.randrange(1, p)
        y = sqrt_mod((x * x * x + P256.a * x + b_prime) % p)
        if y is not None:
            return (x, y)


def order_two_point(rng: random.Random) -> dict:
    """Điểm bậc 2 `(x, 0)` trên `E_{a,b'}` với `b' = -x³ - a·x` (x ≠ 0).

    `E_{a,0}` chỉ có một điểm bậc 2 hữu tỷ là `(0,0)` (vì 3 không phải thặng dư bậc hai mod p),
    mà x = 0 lại trùng với quy ước backend mã hoá điểm vô cực thành 32 byte 0 (`p256EcdhX`) — khi đó
    oracle x-only không phân biệt được `d·P = (0,0)` với `d·P = O`. Vì vậy điểm bậc 2 dùng ở đây có
    x ≠ 0; b' ≠ b luôn đúng vì P-256 có bậc lẻ nên không có điểm bậc 2.
    """
    p, a = P256.p, P256.a
    while True:
        x = rng.randrange(1, p)
        b_prime = (-(x * x * x) - a * x) % p
        if b_prime != P256.b:
            return {
                "order": 2,
                "x": str(x),
                "y": "0",
                "b_prime": str(b_prime),
                "curve_order": None,
                "method": "điểm bậc 2 (x, 0) với b' = -x³ - a·x (bậc nhóm của E_{a,b'} không cần biết)",
                "trials": 1,
            }


def cofactor_point(b_prime: int, order: int, r: int, rng: random.Random,
                   *, avoid_zero_x: bool = True, max_tries: int = 64) -> Point | None:
    """Điểm bậc đúng r trên E_{a,b'} khi biết #E = order: R = (order/r)·Q, thử lại nếu R = O.

    `avoid_zero_x`: loại điểm có x = 0 vì backend mã hoá điểm vô cực thành 32 byte 0 (`p256EcdhX`),
    trùng với toạ độ x = 0 — khi đó oracle x-only nhận thêm nhánh giả `g ≡ 0 (mod r)`.
    """
    if order % r:
        return None
    c = arith_curve(b_prime)
    cof = order // r
    for _ in range(max_tries):
        Q = random_point(b_prime, rng)
        R = mul(c, cof, Q)
        if R is None or mul(c, r, R) is not None:
            continue
        if avoid_zero_x and R[0] == 0:
            continue  # x = 0 trùng với cách backend mã hoá điểm vô cực (xem p256_receiver)
        return R
    return None


# --------------------------------------------------------------------------------------------
# Đa thức chia (division polynomials) tại x0 cố định, biểu diễn trong F_p[Y], Y = y².
# --------------------------------------------------------------------------------------------
class DivPoly:
    """`psi_k(x0; a, b)` với `b = Y - c`, `c = x0³ + a·x0`, dạng `(poly theo Y, cờ y)`.

    `psi_k = y^flag · poly(Y)`: chỉ số lẻ không có thừa số y, chỉ số chẵn có đúng một thừa số y.
    Chuẩn hoá: `psi_1 = 1`, `psi_2 = 2y`, `psi_3 = 3x⁴+6ax²+12bx-a²`,
    `psi_4 = 4y·(x⁶+5ax⁴+20bx³-5a²x²-4abx-a³-8b²)` (hệ số 4 là bắt buộc để `psi_5` có số hạng dẫn
    đầu `5x¹²`; đã kiểm chứng toàn bộ tập nghiệm trên đường cong toy, xem test).
    """

    def __init__(self, p: int, a: int) -> None:
        self.p = p
        self.a = a
        self.inv2 = pow(2, -1, p)

    # --- số học đa thức (hệ số little-endian) ---
    @staticmethod
    def trim(f: list[int]) -> list[int]:
        while f and f[-1] == 0:
            f.pop()
        return f

    def add(self, f: list[int], g: list[int]) -> list[int]:
        p = self.p
        out = [0] * max(len(f), len(g))
        for i, c in enumerate(f):
            out[i] = (out[i] + c) % p
        for i, c in enumerate(g):
            out[i] = (out[i] + c) % p
        return self.trim(out)

    def sub(self, f: list[int], g: list[int]) -> list[int]:
        return self.add(f, [(-c) % self.p for c in g])

    def mul(self, f: list[int], g: list[int]) -> list[int]:
        p = self.p
        if not f or not g:
            return []
        out = [0] * (len(f) + len(g) - 1)
        for i, c in enumerate(f):
            if c:
                for j, d in enumerate(g):
                    out[i + j] = (out[i + j] + c * d) % p
        return self.trim(out)

    def eval(self, f: list[int], x: int) -> int:
        r = 0
        for c in reversed(f):
            r = (r * x + c) % self.p
        return r

    def mod(self, f: list[int], m: list[int]) -> list[int]:
        p = self.p
        f = f[:]
        dm = len(m) - 1
        inv = pow(m[-1], -1, p)
        while f and len(f) - 1 >= dm:
            shift = len(f) - 1 - dm
            c = f[-1] * inv % p
            for i, d in enumerate(m):
                f[i + shift] = (f[i + shift] - c * d) % p
            self.trim(f)
        return f

    def divmod(self, f: list[int], m: list[int]) -> tuple[list[int], list[int]]:
        p = self.p
        f = f[:]
        dm = len(m) - 1
        inv = pow(m[-1], -1, p)
        q = [0] * max(0, len(f) - dm)
        while f and len(f) - 1 >= dm:
            shift = len(f) - 1 - dm
            c = f[-1] * inv % p
            q[shift] = c
            for i, d in enumerate(m):
                f[i + shift] = (f[i + shift] - c * d) % p
            self.trim(f)
        return self.trim(q), f

    def gcd(self, f: list[int], g: list[int]) -> list[int]:
        f, g = self.trim(f[:]), self.trim(g[:])
        while g:
            f, g = g, self.mod(f, g)
        if f:
            inv = pow(f[-1], -1, self.p)
            f = [c * inv % self.p for c in f]
        return f

    def powmod(self, base: list[int], e: int, m: list[int]) -> list[int]:
        res = [1]
        base = self.mod(base[:], m)
        while e:
            if e & 1:
                res = self.mod(self.mul(res, base), m)
            base = self.mod(self.mul(base, base), m)
            e >>= 1
        return res

    def roots(self, f: list[int], rng: random.Random) -> list[int]:
        """Mọi nghiệm phân biệt của f trong F_p (Cantor–Zassenhaus trên gcd(f, Y^p - Y))."""
        f = self.trim(f[:])
        if len(f) <= 1:
            return []
        h = self.gcd(f, self.sub(self.powmod([0, 1], self.p, f), [0, 1]))
        if len(h) <= 1:
            return []
        out: list[int] = []
        self._split(h, out, rng)
        return out

    def _split(self, h: list[int], out: list[int], rng: random.Random) -> None:
        if len(h) == 2:
            out.append((-h[0] * pow(h[1], -1, self.p)) % self.p)
            return
        if len(h) <= 1:
            return
        while True:
            s = rng.randrange(self.p)
            g = self.gcd(h, self.sub(self.powmod([s, 1], (self.p - 1) // 2, h), [1]))
            if 1 < len(g) < len(h):
                q, _ = self.divmod(h, g)
                self._split(g, out, rng)
                self._split(q, out, rng)
                return

    # --- đa thức chia ---
    def table(self, x0: int, kmax: int) -> dict[int, tuple[list[int], int]]:
        p, a, inv2 = self.p, self.a, self.inv2
        c = (x0 * x0 * x0 + a * x0) % p
        x2 = x0 * x0 % p
        x3 = x2 * x0 % p
        x4 = x2 * x2 % p
        x6 = x4 * x2 % p
        psi: dict[int, tuple[list[int], int]] = {0: ([], 0), 1: ([1], 0), 2: ([2], 1)}
        psi[3] = (self.trim([(3 * x4 + 6 * a * x2 - a * a - 12 * c * x0) % p, (12 * x0) % p]), 0)
        q = [
            (x6 + 5 * a * x4 - 5 * a * a * x2 - a * a * a - 20 * c * x3 + 4 * a * c * x0 - 8 * c * c) % p,
            (20 * x3 - 4 * a * x0 + 16 * c) % p,
            (-8) % p,
        ]
        psi[4] = (self.trim([4 * v % p for v in q]), 1)

        def mulp(A: tuple[list[int], int], B: tuple[list[int], int]) -> tuple[list[int], int]:
            prod = self.mul(A[0], B[0])
            flag = (A[1] + B[1]) % 2
            if A[1] and B[1]:
                prod = [0] + prod  # y·y = Y
            return (prod, flag)

        for k in range(5, kmax + 1):
            if k % 2 == 1:
                m = (k - 1) // 2
                t1 = mulp(psi[m + 2], mulp(psi[m], mulp(psi[m], psi[m])))
                t2 = mulp(psi[m - 1], mulp(psi[m + 1], mulp(psi[m + 1], psi[m + 1])))
                psi[k] = (self.sub(t1[0], t2[0]), 0)
            else:
                m = k // 2
                e1 = mulp(psi[m + 2], mulp(psi[m - 1], psi[m - 1]))
                e2 = mulp(psi[m - 2], mulp(psi[m + 1], psi[m + 1]))
                E = self.sub(e1[0], e2[0])
                if m % 2 == 0:
                    psi[k] = (self.mul([v * inv2 % p for v in psi[m][0]], E), 1)
                else:
                    if not E or E[0] != 0:
                        raise AssertionError("E phải chia hết cho Y")
                    psi[k] = (self.mul(psi[m][0], [v * inv2 % p for v in E[1:]]), 1)
        return psi


def search_order(r: int, rng: random.Random, *, max_trials: int = 64) -> dict | None:
    """Tìm một điểm bậc nguyên tố r trên một đường cong invalid E_{a,b'} (b' ≠ b của P-256)."""
    p, a = P256.p, P256.a
    dp = DivPoly(p, a)
    for trial in range(1, max_trials + 1):
        x0 = rng.randrange(1, p)
        poly, flag = dp.table(x0, r)[r]
        if flag != 0:
            raise AssertionError("psi_r với r lẻ không được có thừa số y")
        for Y in dp.roots(poly, rng):
            if Y == 0:
                continue  # y = 0 là điểm bậc 2, không phải r-torsion với r lẻ
            y = sqrt_mod(Y)
            if y is None:
                continue  # không phải thặng dư bậc hai ⇒ không có điểm trong F_p
            b_prime = (Y - (x0 * x0 * x0 + a * x0)) % p
            if b_prime == P256.b:
                continue  # trùng P-256 thì không phải điểm invalid
            c = arith_curve(b_prime)
            if mul(c, r, (x0, y)) is None:
                return {
                    "order": r,
                    "x": str(x0),
                    "y": str(y),
                    "b_prime": str(b_prime),
                    "curve_order": None,
                    "method": "division-polynomial search (psi_r theo Y = y², nghiệm trong F_p)",
                    "trials": trial,
                }
    return None


def build_points(orders: tuple[int, ...] = DEFAULT_ORDERS, *, seed: int = 20261218,
                 max_trials: int = 64) -> list[dict]:
    """Sinh bộ điểm bậc nhỏ: ưu tiên đường cong bậc đã biết, còn lại dùng đa thức chia."""
    rng = random.Random(seed)
    known = known_order_curves()
    entries: list[dict] = []
    for r in orders:
        entry = None
        if r == 2:
            entry = order_two_point(rng)
        for kc in known if entry is None else ():
            if kc["order"] % r == 0:
                P = cofactor_point(kc["b_prime"], kc["order"], r, rng)
                if P is not None:
                    entry = {
                        "order": r,
                        "x": str(P[0]),
                        "y": str(P[1]),
                        "b_prime": str(kc["b_prime"]),
                        "curve_order": str(kc["order"]),
                        "method": f"cofactor clearing trên {kc['name']}",
                        "trials": 1,
                    }
                    break
        if entry is None:
            entry = search_order(r, rng, max_trials=max_trials)
        if entry is None:
            raise RuntimeError(f"không tìm được điểm bậc {r}")
        entries.append(entry)
    return entries


def verify_entry(entry: dict) -> bool:
    """`order·P = O` trên E_{a,b'} và P KHÔNG nằm trên P-256 (tức b' ≠ b)."""
    x, y, b_prime, r = int(entry["x"]), int(entry["y"]), int(entry["b_prime"]), int(entry["order"])
    if b_prime == P256.b:
        return False
    c = arith_curve(b_prime)
    P = (x, y)
    return (y * y - (x * x * x + P256.a * x + b_prime)) % P256.p == 0 and mul(c, r, P) is None


def write_cache(path: Path | None = None, *, orders: tuple[int, ...] = DEFAULT_ORDERS,
                seed: int = 20261218) -> Path:
    """Dò lại toàn bộ điểm bậc nhỏ và ghi cache (chỉ dữ liệu công khai + provenance)."""
    out = path or CACHE_PATH
    entries = build_points(orders, seed=seed)
    for e in entries:
        e["verified"] = verify_entry(e)
    payload = {
        "curve": {"name": P256.name, "p": str(P256.p), "a": str(P256.a), "b": str(P256.b), "n": str(P256.n)},
        "known_order_curves": [
            {"name": k["name"], "b_prime": str(k["b_prime"]), "order": str(k["order"]),
             "provenance": k["provenance"]}
            for k in known_order_curves()
        ],
        "note": ("Điểm bậc nhỏ trên đường cong invalid THẬT cùng trường p của P-256 (a = -3). "
                 "Không chứa khoá receiver hay bất kỳ bí mật nào."),
        "points": entries,
    }
    out.write_text(json.dumps(payload, indent=2) + "\n")
    return out


def load_points(path: Path | None = None) -> list[dict]:
    """Đọc bộ điểm bậc nhỏ từ cache (không dò lại)."""
    src = path or CACHE_PATH
    if not src.exists():
        raise FileNotFoundError(
            f"thiếu {src}; chạy `python -m lab.track_d.p256_points` để dò lại (vài phút)")
    return json.loads(src.read_text())["points"]


def points_as_tuples(path: Path | None = None) -> list[tuple[Point, int]]:
    """(điểm, bậc) đã sắp theo bậc tăng dần — đầu vào cho solver."""
    pts = [( (int(e["x"]), int(e["y"])), int(e["order"]) ) for e in load_points(path)]
    return sorted(pts, key=lambda t: t[1])


if __name__ == "__main__":
    import time

    t0 = time.time()
    out = write_cache()
    print(f"wrote {out} in {time.time() - t0:.1f}s")
    for e in json.loads(out.read_text())["points"]:
        print(f"  order {e['order']:>4}  b'={e['b_prime'][:12]}…  verified={e['verified']}  {e['method']}")
