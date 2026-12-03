"""V04 — backup / restore of lab evidence with round-trip integrity and safe extraction.

backup() tars paths relative to a base (repo root), so restore() recreates the same tree. On
restore, any member whose name escapes the destination (absolute or `..`) is skipped by an
explicit name check, and the stdlib `data` filter rejects link members that escape (raising
FilterError, which restore catches and skips). restore continues past a rejected member, so a
tampered archive cannot write outside dest and does not abort the whole restore.
"""

import hashlib
import tarfile
from pathlib import Path


def digest_tree(root: Path) -> dict:
    """relative-path -> sha256 for every file under root (sorted, stable)."""
    root = Path(root)
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(root)).replace("\\", "/")] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def backup(paths: list[Path], out_tar: Path, base: Path) -> Path:
    base = Path(base).resolve()
    out_tar = Path(out_tar)
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar, "w:gz") as tf:
        for p in paths:
            p = Path(p).resolve()
            tf.add(p, arcname=str(p.relative_to(base)))
    return out_tar


def _is_safe_member(name: str) -> bool:
    if name.startswith("/") or name.startswith("\\"):
        return False
    return not any(part == ".." for part in Path(name).parts)


def restore(tar: Path, dest: Path) -> list[Path]:
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    with tarfile.open(tar, "r:gz") as tf:
        for member in tf.getmembers():
            if not _is_safe_member(member.name):
                continue
            target = (dest / member.name).resolve()
            try:
                target.relative_to(dest)
            except ValueError:
                continue  # escapes dest
            try:
                tf.extract(member, dest, filter="data")  # safe: name validated + stdlib data filter
            except tarfile.FilterError:
                continue  # the data filter rejected it (absolute/escaping link) — skip, keep going
            except TypeError:  # Python < 3.12 has no filter arg
                if member.issym() or member.islnk():
                    continue  # no data filter available: refuse links defensively
                tf.extract(member, dest)
            written.append(target)
    return written


if __name__ == "__main__":
    import sys
    root = Path(__file__).resolve().parents[2]
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "runtime" / "backup.tar.gz"
    print(backup([root / "runs", root / "data" / "public-corpus"], out, base=root))
