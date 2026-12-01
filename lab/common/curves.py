"""Curve registry: textbook toy curve, D1 corpus loader, brute-force point counting."""

import json
from pathlib import Path

from lab.common.ec import Curve

D1_PATH = Path(__file__).resolve().parents[2] / "data" / "public-corpus" / "D1" / "curves.json"

# y^2 = x^3 + 2x + 2 over F_17, G = (5, 1), #E = 19 (Paar & Pelzl, Understanding Cryptography, ch. 9).
TOY17 = Curve("toy17", 17, 2, 2, (5, 1), 19, 1)


def count_points(p: int, a: int, b: int) -> int:
    """#E(F_p) including infinity, by Legendre symbols. Only for p < 2**22."""
    if p >= 2**22:
        raise ValueError("count_points is brute force; use p < 2**22")
    total = 1
    half = (p - 1) // 2
    for x in range(p):
        rhs = (x * x * x + a * x + b) % p
        if rhs == 0:
            total += 1
        elif pow(rhs, half, p) == 1:
            total += 2
    return total


def _curve(entry: dict) -> Curve:
    return Curve(
        entry["name"],
        int(entry["p"]),
        int(entry["a"]),
        int(entry["b"]),
        (int(entry["Gx"]), int(entry["Gy"])),
        int(entry["n"]),
        int(entry["h"]),
    )


def load_d1(path: Path | None = None) -> dict[str, Curve]:
    data = json.loads((path or D1_PATH).read_text())
    return {e["name"]: _curve(e) for e in data["curves"]}
