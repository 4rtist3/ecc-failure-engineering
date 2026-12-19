"""Task 17 guard — no tracked file may point at a path that was deleted, revive the old `vulnerable` profile,
or name a verification log that does not exist.

Deleted on purpose: docs/plans/ (superseded by docs/superpowers/plans), lab/spikes (promoted to lab/track_e/hnp.py),
the binary security-architecture.docx/.pdf (regenerate with scripts/docs/export_security_doc.py), the
byte-identical Proposal_Master_Topic14_ECC.docx, and the per-gate docs/experiments/Q*.md (now acceptance.md).
The profile set is standard / fixed / D_missing_validation / E_nonce_bias / F_vulnerable_build / G_weak_policy;
a profile literally named `vulnerable` no longer exists. (The words vulnerable/fixed are still fine for CVE
versions, e.g. "vulnerable 3.0.15 vs patched 3.0.16".)
"""

import re
from pathlib import Path
import os

from lab.common.environment import REPO_ROOT

# Files that legitimately NAME the forbidden strings: this guard and the tests that assert their absence,
# plus the design/plan history.
EXEMPT_PREFIXES = ("docs/superpowers/", ".superpowers/", "lab/tests/", "services/backend/test/")

DELETED_PATHS = [
    r"docs/plans/",
    r"security-architecture\.(?:pdf|docx)",
    r"lab[./]spikes",
    r"Proposal_Master_Topic14_ECC\.docx",
    r"experiments/Q\d-[A-Za-z0-9-]+\.md",
    r"\bQ\d-(?:chain|backend|dapp|corpus|track-[ef]|tracks-d-g|cve|handoff)\.md",
]
# `vulnerable` used as a PROFILE name (flag, env var, yaml file, profile list).
OLD_PROFILE = [
    r"PROFILE=vulnerable",
    r"--profile[ =]vulnerable",
    r"vulnerable\.yaml",
    r"\bprofiles?\s+[`'\"]?vulnerable\b",
    r"standard\s*[,/]\s*vulnerable\s*[,/]\s*fixed",
    r"standard\s*[,/]\s*vulnerable\b",
    r"\{standard,\s*vulnerable",
    r"standard\s+/\s+vulnerable",
]
# A path under docs/report/verification/ named by any text file must exist: the 18/12 review wave found the
# report pointing at a log that had never been committed, and nothing else caught it.
VERIFICATION_REF = re.compile(r"docs/report/verification/([A-Za-z0-9._-]+\.(?:txt|log|json|md))")


SKIP_DIRS = {".git", "node_modules", "runs", "runtime", ".venv", "lib", "__pycache__", "data", "out", "cache",
             "dist", "build", "broadcast", ".pytest_cache", ".ruff_cache"}


def _tracked_text_files():
    """Walk the tree (git may not be usable inside the container); generated/vendored dirs are skipped."""
    for dirpath, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = Path(dirpath) / name
            rel = path.relative_to(REPO_ROOT).as_posix()
            if rel.startswith(EXEMPT_PREFIXES) or "pnpm-lock" in rel or path.stat().st_size > 2_000_000:
                continue
            try:
                yield rel, path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue  # binary (png/docx/pdf)


def _hits(patterns):
    rx = re.compile("|".join(patterns))
    found = []
    for rel, text in _tracked_text_files():
        for i, line in enumerate(text.splitlines(), 1):
            if rx.search(line):
                found.append(f"{rel}:{i}: {line.strip()[:120]}")
    return found


def _missing_verification_refs():
    """Every `docs/report/verification/<file>` a text file names must exist on disk."""
    missing = set()
    for rel, text in _tracked_text_files():
        for name in VERIFICATION_REF.findall(text):
            if not (REPO_ROOT / "docs" / "report" / "verification" / name).is_file():
                missing.add(f"{rel}: {name}")
    return sorted(missing)


def test_no_dangling_doc_references():
    hits = _hits(DELETED_PATHS)
    assert not hits, "references to deleted paths:\n" + "\n".join(hits)
    missing = _missing_verification_refs()
    assert not missing, "references to verification logs that do not exist:\n" + "\n".join(missing)


def test_no_old_vulnerable_profile_vocabulary():
    hits = _hits(OLD_PROFILE)
    assert not hits, "docs/code still describe a `vulnerable` profile:\n" + "\n".join(hits)


def test_deleted_files_stay_deleted():
    for rel in ("docs/plans", "lab/spikes", "docs/report/security-architecture.pdf",
                "docs/report/security-architecture.docx", "docs/spec/Proposal_Master_Topic14_ECC.docx"):
        assert not (REPO_ROOT / rel).exists(), rel
    assert not list((REPO_ROOT / "docs" / "experiments").glob("Q[0-9]-*.md"))
    assert (REPO_ROOT / "docs" / "experiments" / "acceptance.md").is_file()
    assert (REPO_ROOT / "docs" / "report" / "security-architecture.md").is_file()
