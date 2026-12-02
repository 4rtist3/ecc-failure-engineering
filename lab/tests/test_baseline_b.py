"""Task 2 — baseline B: Pohlig–Hellman on a smooth curve + domain validation (L07-B)."""

from lab.baselines.invalid_curve.domain_validation import validate
from lab.baselines.invalid_curve.pohlig_hellman import solve
from lab.common.ec import Curve, mul
from lab.common.invalid_curve import TARGET, small_order_points

# Weak curve: y^2 = x^3 + 2x + 6 over F_65519, order 65296 = 16·7·11·53, generator (1,3).
WEAK = Curve("weak-b6", 65519, 2, 6, (1, 3), 65296, 1)
WEAK_FACTORS = [16, 7, 11, 53]


def test_pohlig_hellman_recovers_smooth_dlp():
    d_true = 12345 % WEAK.n
    Q = mul(WEAK, d_true, WEAK.G)
    d, ops = solve(WEAK, WEAK.G, Q, WEAK_FACTORS)
    assert d is not None
    assert mul(WEAK, d, WEAK.G) == Q
    assert ops > 0


def test_domain_validation_accepts_valid_rejects_invalid():
    assert validate(TARGET, TARGET.G) is True
    for P, _, _ in small_order_points(50):
        assert validate(TARGET, P) is False
    assert validate(TARGET, None) is False
