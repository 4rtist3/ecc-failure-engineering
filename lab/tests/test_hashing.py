"""Guards for the shared SHA-256 conventions (lab/common/hashing.py).

Every helper is re-derived here with a one-line `hashlib` call on purpose: the module now underlies
key fingerprints, run manifests, corpus ids and the runner's isolation check, so a mistake in it has
to fail loudly instead of quietly changing artifacts.
"""

import hashlib
from pathlib import Path

from lab.common.hashing import (key_fingerprint, message_hash, sha256_bytes, sha256_file, sha256_int,
                                sha256_text, tree_digests)

P256_N = 2**256 - 2**224 + 2**192 + 2**96 - 1
TOY_N = 2**128 - 12451


def test_file_digest_streams_and_matches_the_one_liner(tmp_path):
    blob = bytes(range(256)) * 600  # 153 600 B: more than one 64 KiB chunk, so streaming is exercised
    p = tmp_path / "artifact.bin"
    p.write_bytes(blob)
    assert sha256_file(p) == hashlib.sha256(blob).hexdigest()
    assert sha256_file(p) == hashlib.sha256(p.read_bytes()).hexdigest()


def test_text_bytes_and_int_digests_are_one_hash_in_three_shapes():
    msg = "track-f-sig-7"
    raw = msg.encode()
    digest = hashlib.sha256(raw).digest()
    assert sha256_text(msg) == digest.hex()
    assert sha256_bytes(raw) == digest
    assert sha256_int(raw) == int.from_bytes(digest, "big")


def test_key_fingerprint_hashes_the_decimal_string_and_never_leaks_the_scalar():
    d = 0x9A7C4F2E11B3D8A6F50C9E7B2D14A6380F5C1E9B7A3D20F84C6E1B5A9D3F70C2
    fp = key_fingerprint(d)
    assert fp == hashlib.sha256(str(d).encode()).hexdigest()
    assert str(d) not in fp and format(d, "x") not in fp


def test_message_hash_takes_the_leftmost_bitlen_bits_of_the_order():
    msg = b"sample"
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    assert message_hash(msg, P256_N) == e  # bitlen(n) == 256: nothing is truncated
    assert message_hash(msg, TOY_N) == e >> (256 - 128)  # a 128-bit order: the top half
    assert message_hash(msg, TOY_N).bit_length() <= 128
    assert message_hash(msg, 2**384 - 317) == e  # order wider than the hash: no shift, no exception


def test_tree_digests_is_sorted_relative_and_skips_by_name(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.json").write_text("{}")
    (tmp_path / "sub" / "b.json").write_text('{"b": 1}')
    (tmp_path / "stdout.log").write_text("runner noise")
    d = tree_digests(tmp_path, skip=frozenset({"stdout.log"}))
    assert list(d) == ["a.json", "sub/b.json"]
    assert d["a.json"] == hashlib.sha256(b"{}").hexdigest()
    assert d["sub/b.json"] == hashlib.sha256(b'{"b": 1}').hexdigest()


def test_tree_digests_follows_links_only_when_asked(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("d=1")
    root = tmp_path / "root"
    root.mkdir()
    (root / "real").write_text("x")
    (root / "link").symlink_to(outside / "secret")
    assert set(tree_digests(root)) == {"real"}  # default: a backup round trip may only compare files
    followed = tree_digests(root, follow_symlinks=True)
    assert set(followed) == {"real", "link"}
    assert followed["link"] == hashlib.sha256(b"d=1").hexdigest()


def test_the_two_wrappers_keep_their_opposite_link_policies(tmp_path):
    """The isolation check must see THROUGH a link; a backup round trip must NOT."""
    from lab.common.run_support import digests
    from lab.ops.backup import digest_tree

    (tmp_path / "truth").mkdir()
    (tmp_path / "truth" / "key").write_text("d=1")
    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "real").write_text("x")
    (tmp_path / "public" / "leak").symlink_to(tmp_path / "truth" / "key")

    assert set(digest_tree(tmp_path / "public")) == {"real"}
    assert set(digests(tmp_path / "public")) == {"real", "leak"}
    assert digests(tmp_path / "public")["leak"] == hashlib.sha256(b"d=1").hexdigest()


def test_no_module_reimplements_the_shared_digests():
    """The conventions live in lab/common/hashing.py; a new private copy is how artifacts drift apart.

    Passing `hashlib.sha256` as RFC 6979's `hashfunc` is not a reimplementation and stays allowed —
    the guard looks for a CALL. Tests may (and do) re-derive digests independently.
    """
    root = Path(__file__).resolve().parents[2]
    offenders = []
    for p in sorted((root / "lab").rglob("*.py")) + sorted((root / "evidence").rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if rel == "lab/common/hashing.py" or rel.startswith("lab/tests/"):
            continue
        if "hashlib.sha256(" in p.read_text():
            offenders.append(rel)
    assert offenders == []
