import json
import random
from pathlib import Path

from lab.common.adapter import AdapterInfo
from lab.common.curves import TOY17
from lab.common.ec import mul
from lab.common.hashing import key_fingerprint


class ToyKeyTarget:
    """Random private key on TOY17; public Q in observations, d only in truth."""

    def __init__(self, seed: int = 0):
        self.d = random.Random(seed).randrange(1, TOY17.n)

    def describe(self) -> AdapterInfo:
        return AdapterInfo("ecdlp", "toy17", "synthetic", "test", ["keygen"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        (truth_dir / "private_key").write_text(str(self.d))
        (truth_dir / "key_fingerprint").write_text(key_fingerprint(self.d))
        Qx, Qy = mul(TOY17, self.d, TOY17.G)
        (truth_dir / "public_key.json").write_text(json.dumps({"curve": "toy17", "Qx": str(Qx), "Qy": str(Qy)}))

    def execute(self, public_dir: Path) -> None:
        Qx, Qy = mul(TOY17, self.d, TOY17.G)
        line = {"type": "public_key", "curve": "toy17", "Qx": str(Qx), "Qy": str(Qy)}
        (public_dir / "observations.jsonl").write_text(json.dumps(line) + "\n")

    def collect(self) -> dict:
        return {}

    def cleanup(self) -> None:
        pass
