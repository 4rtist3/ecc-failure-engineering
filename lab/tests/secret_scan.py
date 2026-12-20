"""Token-level secret scan over the surface a solver can influence (shared by two guards).

Two guards publish a run's artifacts and then check that the run's private key did not travel with them:
`lab/tests/test_review_fixes.py` (a solver that tries to smuggle the key through its metrics block) and
`lab/tests/test_oracle_runner.py` (the real Track D solver, which legitimately recovered the key into
`candidate.json`). Both used to look for the key as a RAW SUBSTRING of `metrics.json`, `evaluation.json` and
`report.md`, so they went red on their own whenever the digits of a short key sat inside an unrelated
number — measured on 20/12 in `docs/report/verification/secret-scan-coincidence-w14-2026-12-20.txt`.
`lab/tests/test_ecdlp.py` was fixed for the same reason on 19/12
(`docs/report/verification/secret-scan-coincidence-2026-12-19.txt`) and keeps its own copy of the reference
implementation; the 20/12 log re-measures that the two agree.

What is scanned is the SURFACE a solver can influence, never the whole run directory:

* `metrics.json` — the runner's own numbers plus the allowlisted, namespaced solver metrics;
* `evaluation.json` — written by the evaluator from its own checks;
* every `## …` section of `report.md` except the three the runner fills from its own metadata
  (`## Run`, `## Environment`, `## Limitations`) — what remains is pinned to `## Metrics` and
  `## Evaluation`, so a filter that scanned less would turn the module's own assertions red.

`solver_seconds` is masked on purpose: the runner measures it, no solver can write it, and its six decimals
are the one place in that surface where the digits of a key can coincide by chance. `stdout.log` and
`stderr.log` are NOT part of the surface — they are the solver's own logs, excluded from the tamper digests
by design (`lab.common.run_support.RUNNER_LOGS`), and no artifact this scan guards is built from them.

A token is a maximal run of `[A-Za-z0-9]`, so `"d": 12345`, `d=12345`, `leaked_key_12345`, `0x3039` and
`0X3039` are published values while the digits inside `group_ops: 9912345` or a digest are not. Two shapes
are deliberately not detected — a key glued to letters (`privkey12345`) and a bare hex value with no `0x`
prefix (`3039`) — for the reasons measured in the 19/12 log; no writer in this repo emits either.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

#: A token: a maximal run of alphanumerics.
TOKEN = re.compile(r"[A-Za-z0-9]+")

#: The sections of a run report that carry no solver data — the runner writes them from its own metadata.
RUNNER_ONLY_SECTIONS = frozenset({"## Run", "## Environment", "## Limitations"})

#: What the runner's wall-clock measurement is replaced with before the scan.
MASKED = "<runner-wall-clock>"


def secret_forms(d: int) -> tuple[str, ...]:
    """Every textual form a private key could be published in (duplicates dropped, order kept)."""
    return tuple(dict.fromkeys((str(d), hex(d), hex(d).upper())))


def published_secret_hits(text: str, d: int) -> list[str]:
    """The forms of `d` that occur in `text` as a standalone value; empty means nothing leaked."""
    tokens = set(TOKEN.findall(text))
    return [form for form in secret_forms(d) if form in tokens]


def solver_surface(run_dir: Path, metrics: dict | None = None) -> str:
    """The text of the artifacts a solver can influence, with the runner's wall-clock value masked."""
    if metrics is None:
        metrics = json.loads((run_dir / "metrics.json").read_text())
    masked = {k: (MASKED if k == "solver_seconds" else v) for k, v in metrics.items()}
    return "\n".join([
        json.dumps(masked, indent=2, ensure_ascii=False),
        (run_dir / "evaluation.json").read_text(),
        _report_sections((run_dir / "report.md").read_text()),
    ])


def _report_sections(report: str) -> str:
    """Every `## …` section of a run report except the runner-only ones, without the wall-clock row."""
    out: list[str] = []
    keep, dropped = False, 0
    for line in report.splitlines():
        if line.startswith("## "):
            keep = line.strip() not in RUNNER_ONLY_SECTIONS
        if line.startswith("| solver_seconds |"):
            dropped += 1
            continue
        if keep:
            out.append(line)
    # The row has to be there for the masking to mean anything: a report that stopped printing it would
    # otherwise be scanned with its wall-clock digits back in, silently.
    assert dropped == 1, f"the run report must carry exactly one solver_seconds row, found {dropped}"
    # … and the surface has to be the sections a solver can influence, no fewer: a filter that dropped
    # everything would leave the assertion above true and scan nothing at all. A new section in a run
    # report turns this red on purpose — someone has to decide whether the scan covers it.
    kept = [line.strip() for line in out if line.startswith("## ")]
    assert kept == ["## Metrics", "## Evaluation"], f"the scanned sections are {kept}"
    return "\n".join(out)
