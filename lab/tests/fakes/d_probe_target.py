"""Fake Track D target for oracle_runner plumbing tests: writes a static key to truth and the
attack's small-order points to the public dir. A fixed d (from config params) keeps the
isolation test able to assert the scalar never appears in public artifacts.
"""

import json
import secrets
from pathlib import Path

from lab.common.adapter import AdapterInfo
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint
from lab.common.invalid_curve import TARGET, small_order_points


class DProbeTarget:
    def __init__(self) -> None:
        self.d = None

    def describe(self) -> AdapterInfo:
        return AdapterInfo("ecdh-invalid-curve", TARGET.name, "synthetic", "lab-python", ["ecdh"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        self.d = 1 + secrets.randbelow(TARGET.n - 1)
        (truth_dir / "private_key").write_text(str(self.d))
        (truth_dir / "key_fingerprint").write_text(key_fingerprint(self.d))
        Qx, Qy = mul(TARGET, self.d, TARGET.G)
        (truth_dir / "public_key.json").write_text(json.dumps({"curve": TARGET.name, "Qx": str(Qx), "Qy": str(Qy)}))

    def execute(self, public_dir: Path) -> None:
        Qx, Qy = mul(TARGET, self.d, TARGET.G)
        (public_dir / "observations.jsonl").write_text(
            json.dumps({"type": "public_key", "curve": TARGET.name, "Qx": str(Qx), "Qy": str(Qy)}) + "\n")
        pts = [{"x": str(P[0]), "y": str(P[1]), "order": r} for P, r, _ in small_order_points(200)]
        (public_dir / "points.json").write_text(json.dumps({"points": pts}))

    def collect(self) -> dict:
        return {"n_bits": TARGET.n.bit_length()}

    def cleanup(self) -> None:
        self.d = None
