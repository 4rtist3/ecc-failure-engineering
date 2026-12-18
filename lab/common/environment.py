"""Describe the host a run executed on (written to environment.json)."""

import os
import platform
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _cpu_model() -> str:
    try:
        if sys.platform == "darwin":
            return subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                  capture_output=True, text=True, timeout=5).stdout.strip()
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return platform.processor() or "unknown"


def _git_commit() -> str:
    """`$GIT_COMMIT` nếu có, else `git rev-parse HEAD`, else `"unknown"` — never guessed.

    Cùng chính sách với `lab.run_track.git_commit()` và `evidence/extract_evidence.py`: biến môi trường
    thắng vì container `ecclab/lab` chỉ mount worktree (`.git` trỏ tới đường dẫn host mà `git` trong
    container không giải được), và `make` đã export `GIT_COMMIT` với đúng fallback đó. Trước đây hàm này
    bỏ qua biến môi trường nên mọi run sinh trong container ghi `git_commit: "unknown"` vào
    `environment.json` trong khi manifest của cùng run lại ghi commit thật.
    """
    env = os.environ.get("GIT_COMMIT", "").strip()
    if env:
        return env
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def describe_environment(seed: int) -> dict:
    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "cpu_model": _cpu_model(),
        "git_commit": _git_commit(),
        "seed": seed,
    }
