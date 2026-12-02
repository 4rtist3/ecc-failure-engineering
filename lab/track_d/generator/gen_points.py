"""Track D generator D4: point fixtures with reference-checked classification.

Classes: valid (on target, correct subgroup), infinity, out_of_range, off_curve
(on a wrong curve, large order), subgroup (on an invalid curve, small prime order —
the invalid-curve attack inputs). Each fixture's `expected` is what classify_point
returns, so a target that over-rejects valid controls is detectable.
"""

import json
from pathlib import Path

from lab.common.ec import mul
from lab.common.invalid_curve import TARGET, classify_point, small_order_points

D4_PATH = Path(__file__).resolve().parents[3] / "data" / "public-corpus" / "D4" / "points.json"


def _fx(idx: int, cls: str, P, curve_b: int, provenance: str) -> dict:
    x, y = (None, None) if P is None else (str(P[0]), str(P[1]))
    return {
        "id": f"D4-{cls}-{idx}",
        "class": cls,
        "x": x,
        "y": y,
        "curve_b": str(curve_b),
        "provenance": provenance,
        "expected": classify_point(TARGET, P),
    }


def generate() -> list[dict]:
    fx: list[dict] = []
    # valid controls (≥2): G and 2G on the target curve.
    fx.append(_fx(0, "valid", TARGET.G, TARGET.b, "target generator G"))
    fx.append(_fx(1, "valid", mul(TARGET, 2, TARGET.G), TARGET.b, "2·G on target"))
    # infinity, out_of_range, off_curve.
    fx.append(_fx(0, "infinity", None, TARGET.b, "point at infinity"))
    fx.append(_fx(0, "out_of_range", (TARGET.p, 0), TARGET.b, "x = p (out of field)"))
    fx.append(_fx(0, "off_curve", (1, 256), TARGET.b, "on E_{a,14}, large order"))
    # subgroup: small-order points from the smooth invalid curves.
    for i, (P, r, c) in enumerate(small_order_points(max_order=200)):
        fx.append(_fx(i, "subgroup", P, c.b, f"order {r} on invalid curve b={c.b}"))
    return fx


def write(path: Path | None = None) -> None:
    out = path or D4_PATH
    out.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "target": {"p": str(TARGET.p), "a": str(TARGET.a), "b": str(TARGET.b), "n": str(TARGET.n)},
        "points": generate(),
    }
    out.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    write()
    print(D4_PATH)
