"""The CVE reference log is generated, and the values its verdicts quote are not allowed to drift.

`docs/report/verification/cve-reference-check-2026-12-19.txt` has to be exactly what
`scripts/docs/gen_cve_reference_log.py` renders from the committed raw responses, and every bound and
description phrase a hand-written verdict quotes has to be in the response that verdict cites.

Nothing read the log before the twelfth review wave (12-B MINOR-9): the script was the only source of a file
the report quotes in four places, so a hand edit of the log would have gone unnoticed, and the ten values the
verdicts quote — six structured bounds and four description phrases the script itself reads out of the raw
NVD responses — had no cross-check against those responses.
"""

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "docs" / "gen_cve_reference_log.py"
COMMITTED = ROOT / "docs" / "report" / "verification" / "cve-reference-check-2026-12-19.txt"


def _script():
    """The generator, loaded by path: it lives under `scripts/`, which is not an importable package."""
    spec = importlib.util.spec_from_file_location("gen_cve_reference_log", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_value_a_verdict_quotes_is_in_the_response_it_cites():
    """The verdicts are written by hand; the values they quote are read from the raw response here."""
    module = _script()
    found = 0
    for cve_id, (_, why) in module.VERDICTS.items():
        record = json.loads((module.NVD / f"{cve_id}.json").read_text())["vulnerabilities"][0]["cve"]
        matches = [m for m in module.vulnerable_matches(record)
                   if any(k in m["criteria"] for k in module.COMPONENT_KEYS[cve_id])]
        bounds = {(k, m[k]) for m in matches for k in module.BOUND_KEYS if k in m}
        description = next(d["value"] for d in record["descriptions"] if d["lang"] == "en")
        for key, value in re.findall(r"\b(version(?:Start|End)(?:Including|Excluding)) ([0-9][0-9.]*)", why):
            assert (key, value) in bounds, f"{cve_id}: the verdict quotes {key} {value}, which the record lacks"
            found += 1
        for phrase in re.findall(r'"([^"]+)"', why):
            assert phrase in description, f"{cve_id}: the verdict quotes {phrase!r}, which the description lacks"
            found += 1
    assert found, "no verdict quotes a value any more — the check this test carries would be vacuous"
    # the generator refuses to write a log whose verdicts drifted, and its gate has to cover what this test sees
    assert module.check_verdict_sources() == found


def test_the_committed_reference_log_is_what_the_script_renders():
    """A hand edit of the log — or a change to the script that was never regenerated — turns this red."""
    module = _script()
    assert COMMITTED.is_file(), "the reference log is committed evidence the report quotes"
    assert module.render().encode("utf-8") == COMMITTED.read_bytes()


def test_the_rendered_log_never_goes_over_120_columns():
    """The log is read in a terminal: the script wraps at 118 columns and promises never to exceed 120."""
    module = _script()
    over = [(i, len(line)) for i, line in enumerate(module.render().splitlines(), 1) if len(line) > 120]
    assert over == []
