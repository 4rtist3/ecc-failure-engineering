"""Run directories that never collide: two runs inside the same second get -2, -3 … suffixes."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path


def next_run_name(parent: Path, prefix: str = "") -> str:
    """A stamp name that `<parent>/<prefix><name>` does not exist yet — WITHOUT creating anything.
    For callers that build the directory themselves (e.g. <parent>/<track>-<stamp>)."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name, i = ts, 1
    while (parent / f"{prefix}{name}").exists():
        i += 1
        name = f"{ts}-{i}"
    return name


def new_run_dir(parent: Path) -> Path:
    d = parent / next_run_name(parent)
    d.mkdir(parents=True)
    return d
