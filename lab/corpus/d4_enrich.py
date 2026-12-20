"""D4 enrichment — point-validation corpus fields required by the Revised spec (§12 D4).

Adds curve_id, on_curve (checked against the target curve), subgroup_class, validator_result,
protocol_result and vulnerable_behavior. `validator_result` is what a correct validator must do;
`protocol_result` is the fixed-receiver outcome; `vulnerable_behavior` records what the
vulnerable receiver does (accepting the point) so the oracle is explicit.
"""

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
D4_PATH = ROOT / "data" / "public-corpus" / "D4" / "points.json"

_CLASS_TO_SUBGROUP = {
    "valid": "prime_order",
    "infinity": "infinity",
    "out_of_range": "out_of_range",
    "off_curve": "off_curve",
    "subgroup": "small_subgroup",
}

#: curve_id ghi trong artifact D4 (dùng chung cho enrich_point và build_d4)
_CURVE_ID = "D4-target"


def _on_curve(p: int, a: int, b: int, x, y) -> bool:
    if x is None or y is None:
        return False
    return (int(y) * int(y) - (int(x) ** 3 + a * int(x) + b)) % p == 0


def enrich_point(point: dict, target: dict) -> dict:
    p, a, b = int(target["p"]), int(target["a"]), int(target["b"])
    on_curve = _on_curve(p, a, b, point.get("x"), point.get("y"))
    cls = point["class"]
    if cls not in _CLASS_TO_SUBGROUP:
        raise ValueError(f"unknown point class {cls!r} (known: {sorted(_CLASS_TO_SUBGROUP)})")
    valid = cls == "valid"
    out = dict(point)
    out.update({
        "curve_id": _CURVE_ID,
        "point_class": cls,  # spec field name; `class` kept as the legacy alias
        "on_curve": on_curve,
        "subgroup_class": _CLASS_TO_SUBGROUP[cls],
        # `infinity` không có toạ độ (x/y là None nên on_curve là False) nhưng vẫn "in_range": lớp này chỉ
        # nói toạ độ không nằm ngoài [0, p), khác hẳn lớp out_of_range; giữ nguyên giá trị đã commit.
        "coordinate_range": "in_range" if cls != "out_of_range" else "out_of_range",
        "validator_result": "accept" if valid else "reject",
        "protocol_result": "accept" if valid else "reject",
        # Receiver lỗi chấp nhận điểm off-curve và điểm bậc nhỏ; điểm hợp lệ thì ai cũng nhận.
        "vulnerable_behavior": "accept" if cls in {"valid", "off_curve", "subgroup"} else "reject",
    })
    return out


def build_d4(path: Path = D4_PATH) -> dict:
    data = json.loads(path.read_text())
    return {**data, "curve_id": _CURVE_ID,
            "points": [enrich_point(pt, data["target"]) for pt in data["points"]]}


def write_d4(path: Path = D4_PATH, out: Path | None = None) -> Path:
    out = out or path
    out.write_text(json.dumps(build_d4(path), indent=2, ensure_ascii=False) + "\n")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    print(write_d4(out=args.out))
