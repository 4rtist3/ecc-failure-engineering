"""Adapter protocol: a target that produces public observations and private ground truth."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass
class AdapterInfo:
    scheme: str
    curve: str
    source_type: str
    build: str
    operations: list[str]


class Adapter(Protocol):
    def describe(self) -> AdapterInfo: ...
    def prepare(self, config: dict, truth_dir: Path) -> None: ...
    def execute(self, public_dir: Path) -> None: ...
    def collect(self) -> dict: ...
    def cleanup(self) -> None: ...
