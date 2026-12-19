"""V04 — backup / restore of lab evidence with round-trip integrity and safe extraction.

backup() tars paths relative to a base (repo root), so restore() recreates the same tree. On
restore, any member whose name escapes the destination (absolute or `..`) is skipped by an
explicit name check, and the stdlib `data` filter rejects link members that escape (raising
FilterError, which restore catches and skips). restore continues past a rejected member, so a
tampered archive cannot write outside dest and does not abort the whole restore.
"""

import tarfile
from pathlib import Path

from lab.common.hashing import tree_digests


def digest_tree(root: Path) -> dict:
    """relative-path -> sha256 for every file under root (sorted, stable); links are NOT followed.

    restore may only write regular files, so a round trip must compare exactly what it is allowed
    to write.
    """
    return tree_digests(Path(root))


def backup(paths: list[Path], out_tar: Path, base: Path) -> Path:
    base = Path(base).resolve()
    out_tar = Path(out_tar)
    archived = [Path(p).resolve() for p in paths]
    # An output INSIDE an archived tree is read back into its own archive (tar reports "file changed as we read
    # it", and the member is a truncated copy of the file still being written): refuse instead of self-swallowing.
    target = out_tar.resolve()
    for p in archived:
        if target == p or p in target.parents:
            raise ValueError(f"backup target {out_tar} is inside the archived path {p}")
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar, "w:gz") as tf:
        for p in archived:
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
                # `filter="data"` is always available (the lab requires Python >= 3.12): it refuses
                # absolute/escaping members and links. There is deliberately NO unfiltered fallback.
                tf.extract(member, dest, filter="data")
            except tarfile.FilterError:
                continue  # rejected by the data filter — skip this member, keep restoring the rest
            written.append(target)
    return written


if __name__ == "__main__":
    import sys
    root = Path(__file__).resolve().parents[2]
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "runtime" / "backup.tar.gz"
    print(backup([root / "runs", root / "data" / "public-corpus"], out, base=root))
