"""Run directories that never collide: two runs inside the same second get -2, -3 … suffixes."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path


def next_run_name(parent: Path, prefix: str = "") -> str:
    """A stamp name that `<parent>/<prefix><name>` does not exist yet — WITHOUT creating anything.
    For callers that build the directory themselves (e.g. <parent>/<track>-<stamp>)."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name, i = ts, 1
    # `lexists`, not `exists`: a broken symlink still occupies the name, and `.exists()` would hand it out
    # again — the caller's `mkdir` then fails on a name this function promised was free.
    while os.path.lexists(parent / f"{prefix}{name}"):
        i += 1
        name = f"{ts}-{i}"
    return name


def new_run_dir(parent: Path) -> Path:
    """Create `<parent>/<stamp>` and return it, retrying when another process took the name first.

    `next_run_name` only checks whether a name is free, so two processes that start in the same second can
    pick the same one; the second `mkdir` (not `exist_ok`) then used to raise FileExistsError even though this
    module promises names that never collide. `mkdir` is the atomic step: whoever wins it owns the name, the
    loser simply asks for the next one — which `next_run_name` is bound to hand out, since the name just lost
    is taken now.
    """
    while True:
        d = parent / next_run_name(parent)
        try:
            d.mkdir(parents=True)
            return d
        except FileExistsError:
            continue
