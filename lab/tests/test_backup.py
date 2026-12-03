"""V04 — backup/restore round-trip integrity + traversal-safe restore."""

import tarfile
from pathlib import Path

from lab.ops.backup import backup, digest_tree, restore


def _make_tree(root: Path):
    (root / "runs" / "A-1").mkdir(parents=True)
    (root / "runs" / "A-1" / "manifest.json").write_text('{"run_id":"A-1"}')
    (root / "runs" / "A-1" / "empty.log").write_text("")  # empty file must survive
    (root / "data").mkdir()
    (root / "data" / "x.json").write_text('{"k":1}')


def test_backup_restore_roundtrip(tmp_path):
    src = tmp_path / "src"; src.mkdir(); _make_tree(src)
    tar = tmp_path / "backup.tar.gz"
    backup([src / "runs", src / "data"], tar, base=src)
    dest = tmp_path / "dest"; dest.mkdir()
    restore(tar, dest)
    assert digest_tree(dest) == digest_tree(src)
    # empty file present
    assert (dest / "runs" / "A-1" / "empty.log").exists()


def test_restore_rejects_path_escape(tmp_path):
    # craft a malicious tar with a ../ entry; restore must not write outside dest
    evil = tmp_path / "evil.tar.gz"
    victim = tmp_path / "victim.txt"
    with tarfile.open(evil, "w:gz") as tf:
        data = b"pwned"
        import io
        info = tarfile.TarInfo("../victim.txt"); info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    dest = tmp_path / "dest"; dest.mkdir()
    restore(evil, dest)
    assert not victim.exists()  # traversal entry was skipped


def test_restore_skips_symlink_escape_without_raising(tmp_path):
    # A tar with a symlink member pointing outside dest must be skipped (filter raises
    # internally), restore continues and still extracts the safe member — no exception.
    import io
    tar = tmp_path / "evil_link.tar.gz"
    with tarfile.open(tar, "w:gz") as tf:
        # safe regular file
        data = b"ok"
        info = tarfile.TarInfo("runs/A-1/good.txt"); info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        # malicious symlink escaping to an absolute path
        link = tarfile.TarInfo("runs/A-1/escape")
        link.type = tarfile.SYMTYPE
        link.linkname = str(tmp_path / "SECRET")
        tf.addfile(link)
    (tmp_path / "SECRET").write_text("secret")
    dest = tmp_path / "dest"; dest.mkdir()
    written = restore(tar, dest)  # must not raise
    assert (dest / "runs" / "A-1" / "good.txt").read_text() == "ok"
    assert not (dest / "runs" / "A-1" / "escape").exists()
