"""Minimal run report generated only from the run's own JSON artifacts (no manual numbers)."""

import json
from pathlib import Path

from lab.common.manifest import RunMeta

LIMITATIONS = {
    "A": "Baseline toán học trên curve toy; không ngoại suy sang P-256/secp256k1/P-521.",
}
DEFAULT_LIMITATION = "Kết quả chỉ đúng trong ngân sách, cấu hình và host đã ghi; không thành công không chứng minh an toàn."


def _load(run_dir: Path, name: str) -> dict:
    try:
        return json.loads((run_dir / name).read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _table(d: dict) -> str:
    rows = "\n".join(f"| {k} | {json.dumps(v, ensure_ascii=False)} |" for k, v in d.items())
    return "| key | value |\n|---|---|\n" + rows


def write_report(run_dir: Path, meta: RunMeta) -> Path:
    env = _load(run_dir, "environment.json")
    metrics = _load(run_dir, "metrics.json")
    evaluation = _load(run_dir, "evaluation.json")
    run = {k: getattr(meta, k) for k in ("run_id", "track", "profile", "source_type", "curve", "build",
                                          "seed", "sample_count", "status", "outcome")}
    text = "\n\n".join([
        f"# Run report {meta.run_id}",
        "## Run\n\n" + _table(run),
        "## Environment\n\n" + _table(env),
        "## Metrics\n\n" + _table(metrics),
        "## Evaluation\n\n" + _table(evaluation),
        "## Limitations\n\n- " + LIMITATIONS.get(meta.track, DEFAULT_LIMITATION)
        + "\n- `completed` chỉ nghĩa pipeline chạy xong; xem outcome để biết kết quả.",
    ]) + "\n"
    out = run_dir / "report.md"
    out.write_text(text)
    return out
