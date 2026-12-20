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


def git_commit() -> tuple[str, str]:
    """(commit, nguồn) — `$GIT_COMMIT`, else `git rev-parse HEAD`, else `"unknown"` — không bao giờ bịa.

    Một định nghĩa cho mọi nơi ghi commit của run: `environment.json`, manifest của runner
    (`lab.common.manifest`), manifest tổng hợp (`lab.run_track`) và `evidence/extract_evidence.py`.
    Biến môi trường thắng vì container `ecclab/lab` chỉ mount worktree (`.git` trỏ tới đường dẫn host mà
    `git` trong container không giải được), và `make` đã export `GIT_COMMIT` với đúng fallback này.
    Giá trị KHÔNG được làm sạch: thứ không phải id 40-hex hay `"unknown"` bị schema từ chối thay vì bị
    viết lại âm thầm.
    """
    env = os.environ.get("GIT_COMMIT", "").strip()
    if env:
        return env, "env GIT_COMMIT"
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True,
                              timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return "unknown", f"git không chạy được ({type(exc).__name__})"
    out = proc.stdout.strip()
    if proc.returncode == 0 and out:
        return out, "git rev-parse HEAD"
    return "unknown", "git rev-parse HEAD thất bại"


def describe_environment(seed: int) -> dict:
    commit, source = git_commit()  # ghi cả nguồn: người đọc phân biệt được commit thật với override $GIT_COMMIT
    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "release": platform.release(),
        "cpu_model": _cpu_model(),
        "git_commit": commit,
        "git_commit_source": source,
        "seed": seed,
    }
