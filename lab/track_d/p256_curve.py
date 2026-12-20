"""Tham số đường cong P-256 cho Track D (chỉ dữ liệu công khai).

Tách khỏi `lab/track_d/p256_receiver.py` để solver (`lab/track_d.solver.solve_d_p256`) gọi được đường cong
mà KHÔNG import module cài đặt receiver — module giữ khoá bí mật `d` trong `P256EcdhOracle`. Bộ canh tĩnh
`lab/tests/truth_isolation.py` kiểm đúng tính chất đó cho mọi solver.
"""

from lab.common.curves import load_d1
from lab.common.ec import Curve

P256: Curve = load_d1()["P-256"]
