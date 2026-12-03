"""CVE reproduction attempts. Each module exposes a pure `interpret(observed)->bool` (the
vulnerability decision, unit-tested without network) and `attempt(workdir, runner=...)->dict`
that runs the real build/toolchain and NEVER returns ok=True on failure (any exception ->
{"error","reason"}). Third-party code is built/run in an isolated workdir and never imported.
"""

import subprocess
from pathlib import Path


def default_runner(cmd: list[str], cwd: Path | None = None, env: dict | None = None, timeout: int = 600):
    return subprocess.run(
        cmd, cwd=str(cwd) if cwd else None, env=env, capture_output=True, text=True, timeout=timeout
    )
