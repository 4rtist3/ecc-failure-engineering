"""Domain validation control: the check a fixed ECDH receiver performs before d·P.

Accepts a point only when it is a valid member of the target group; every off-curve or
small-subgroup point (the invalid-curve attack inputs) is rejected.
"""

from lab.common.ec import Curve, Point
from lab.common.invalid_curve import classify_point


def validate(target: Curve, P: Point) -> bool:
    return classify_point(target, P) == "valid"
