import json
import secrets
from pathlib import Path

from lab.common.adapter import AdapterInfo


class FakeAdapter:
    """Writes a random sentinel to truth and a harmless observation to public."""

    def __init__(self, fail_prepare: bool = False):
        self.fail_prepare = fail_prepare
        self.sentinel = "SENTINEL-" + secrets.token_hex(8)
        self.cleaned = False

    def describe(self) -> AdapterInfo:
        return AdapterInfo("fake", "toy17", "synthetic", "fake-1", ["noop"])

    def prepare(self, config: dict, truth_dir: Path) -> None:
        if self.fail_prepare:
            raise RuntimeError("prepare exploded")
        (truth_dir / "secret.txt").write_text(self.sentinel)

    def execute(self, public_dir: Path) -> None:
        (public_dir / "observations.jsonl").write_text(json.dumps({"obs": 1}) + "\n")

    def collect(self) -> dict:
        return {"queries": 1}

    def cleanup(self) -> None:
        self.cleaned = True
