"""Baseline A target: random private key on a D1 toy curve.

The key comes from the OS CSPRNG, not from the public run seed (EV04): the seed only drives
solver randomness, so publishing it does not reveal the key.
"""

import json
import secrets
from pathlib import Path

from lab.common.adapter import AdapterInfo
from lab.common.curves import TOY17, load_d1
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint


class EcdlpToyTarget:
    def __init__(self) -> None:
        self.curve = None
        self.d: int | None = None

    def describe(self) -> AdapterInfo:
        return AdapterInfo("ecdlp", self.curve.name if self.curve else "unset", "synthetic", "lab-python", ["keygen"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        curves = {TOY17.name: TOY17, **load_d1()}
        self.curve = curves[config["curve"]]
        self.d = 1 + secrets.randbelow(self.curve.n - 1)
        (truth_dir / "private_key").write_text(str(self.d))
        (truth_dir / "key_fingerprint").write_text(key_fingerprint(self.d))
        Qx, Qy = mul(self.curve, self.d, self.curve.G)
        # Target-side record of the public key: the evaluator trusts this, never the public dir.
        (truth_dir / "public_key.json").write_text(json.dumps({"curve": self.curve.name, "Qx": str(Qx), "Qy": str(Qy)}))

    def execute(self, public_dir: Path) -> None:
        c = self.curve
        Qx, Qy = mul(c, self.d, c.G)
        line = {"type": "public_key", "curve": c.name, "Qx": str(Qx), "Qy": str(Qy)}
        (public_dir / "observations.jsonl").write_text(json.dumps(line) + "\n")

    def collect(self) -> dict:
        return {"n_bits": self.curve.n.bit_length()}

    def cleanup(self) -> None:
        self.d = None
