"""Traversal-safe resolution of a run artifact path (UI11).

resolve_artifact only returns a path that, after fully resolving symlinks, lies inside
runs_root/<run_id>. It rejects `..`, absolute components, and symlinks that escape the run
directory — so a read-only viewer cannot be tricked into serving files outside runs/.
"""

from pathlib import Path


def is_safe_rel(rel: str) -> bool:
    """A relative path with no absolute root and no `..` component."""
    if not rel or rel.startswith("/") or rel.startswith("\\"):
        return False
    p = Path(rel)
    if p.is_absolute():
        return False
    return not any(part == ".." for part in p.parts)


def _within(base: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(base)
        return True
    except ValueError:
        return False


def resolve_artifact(runs_root: Path, run_id: str, rel: str) -> Path | None:
    """Return the resolved artifact path iff it is safely inside runs_root/run_id, else None."""
    if not is_safe_rel(run_id) or not is_safe_rel(rel):
        return None
    runs_root = Path(runs_root).resolve()
    run_dir = (runs_root / run_id)
    # The run dir itself must be a direct child of runs_root (no escape via run_id).
    if not _within(runs_root, run_dir.resolve()) or run_dir.resolve().parent != runs_root:
        return None
    target = (run_dir / rel)
    if not target.exists():
        return None
    resolved = target.resolve()  # follows symlinks
    if not _within(run_dir.resolve(), resolved):
        return None
    return target
