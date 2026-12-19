"""The lab's SHA-256 conventions in one place.

Every digest the lab writes is SHA-256; only the input shape differs — a file, a string, a message
reduced to the ECDSA `e` bits, the public fingerprint of a private scalar, a whole directory tree.
They live here so the convention is defined once instead of in a dozen private copies.
"""

import hashlib
from pathlib import Path

_CHUNK = 1 << 16


def sha256_file(path: Path) -> str:
    """Hex SHA-256 of a file, streamed in 64 KiB chunks (an artifact never has to fit in memory)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    """Hex SHA-256 of a UTF-8 string."""
    return hashlib.sha256(text.encode()).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    """Raw 32-byte SHA-256 digest (a seed, a key derivation input)."""
    return hashlib.sha256(data).digest()


def sha256_int(data: bytes) -> int:
    """SHA-256 digest read as a big-endian integer — the caller does its own reduction.

    Callers reduce in two deliberately different ways and must keep doing so: `message_hash` takes
    the leftmost bitlen(n) bits (FIPS 186-4), while a few corpus/holdout constructions reduce
    modulo the group order. Unifying them would silently change committed artifacts.
    """
    return int.from_bytes(sha256_bytes(data), "big")


def key_fingerprint(d: int) -> str:
    """Public fingerprint of a private scalar: SHA-256 of its DECIMAL string, never the scalar.

    Targets write it into `truth/` so an evaluator can confirm a recovery without the key ever
    appearing in a public artifact.
    """
    return sha256_text(str(d))


def message_hash(msg: bytes, n: int) -> int:
    """ECDSA message representative `e`: SHA-256 of `msg`, reduced to the leftmost bitlen(n) bits."""
    return sha256_int(msg) >> max(0, 256 - n.bit_length())


def tree_digests(root: Path, *, skip: frozenset[str] = frozenset(),
                 follow_symlinks: bool = False) -> dict[str, str]:
    """relative posix path -> SHA-256 for every regular file under `root` (sorted, stable).

    `skip` drops files by NAME (the runner's own logs). `follow_symlinks=True` hashes what a link
    points at — the run isolation check must see through a link; the default does not, because a
    backup round trip may only compare what restore is allowed to write.
    """
    return {
        p.relative_to(root).as_posix(): sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file() and (follow_symlinks or not p.is_symlink()) and p.name not in skip
    }
