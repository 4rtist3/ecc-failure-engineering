"""Run directories that never collide — including when two processes pick the same name in one second."""

import datetime as dt

from lab.common import paths

STAMP = dt.datetime(2026, 12, 20, 12, 0, 0, tzinfo=dt.UTC)
STAMP_NAME = "20261220T120000Z"


def _freeze_clock(monkeypatch):
    """Pin `paths.datetime` so the stamp cannot roll over between two calls inside one test."""
    class _Frozen(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return STAMP

    monkeypatch.setattr(paths, "datetime", _Frozen)


def test_next_run_name_picks_a_free_name_without_creating_anything(tmp_path, monkeypatch):
    _freeze_clock(monkeypatch)
    assert paths.next_run_name(tmp_path) == STAMP_NAME
    assert list(tmp_path.iterdir()) == [], "next_run_name chỉ chọn tên, không tạo thư mục"
    (tmp_path / STAMP_NAME).mkdir()
    assert paths.next_run_name(tmp_path) == f"{STAMP_NAME}-2"
    (tmp_path / f"{STAMP_NAME}-2").mkdir()
    assert paths.next_run_name(tmp_path) == f"{STAMP_NAME}-3"


def test_next_run_name_honours_the_prefix(tmp_path, monkeypatch):
    """The prefix belongs to the caller (`D-`): the returned NAME never carries it, the suffix still applies."""
    _freeze_clock(monkeypatch)
    assert paths.next_run_name(tmp_path, prefix="D-") == STAMP_NAME
    (tmp_path / f"D-{STAMP_NAME}").mkdir()
    assert paths.next_run_name(tmp_path, prefix="D-") == f"{STAMP_NAME}-2"


def test_new_run_dir_creates_the_directory(tmp_path):
    d = paths.new_run_dir(tmp_path / "runs")
    assert d.is_dir() and d.parent == tmp_path / "runs"


def test_new_run_dir_retries_when_another_process_wins_the_race(tmp_path, monkeypatch):
    """`next_run_name` only checks whether a name is free, so a concurrent process can take it before `mkdir`:
    the loser used to die with FileExistsError instead of taking the next free name."""
    _freeze_clock(monkeypatch)
    real = paths.next_run_name
    calls: list[str] = []

    def racing(parent, prefix=""):
        name = real(parent, prefix)
        calls.append(name)
        if len(calls) == 1:
            (parent / name).mkdir()  # the other process creates it right after the existence check
        return name

    monkeypatch.setattr(paths, "next_run_name", racing)
    d = paths.new_run_dir(tmp_path)

    assert d.is_dir()
    assert calls == [STAMP_NAME, f"{STAMP_NAME}-2"], calls
    assert d.name == f"{STAMP_NAME}-2"
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(calls)


def test_a_broken_symlink_occupies_its_name(tmp_path, monkeypatch):
    """`.exists()` is False for a broken symlink, so the name looked free while `mkdir` would still fail on it
    (and a retry loop built on `.exists()` would spin on it forever): the name must be treated as taken."""
    _freeze_clock(monkeypatch)
    (tmp_path / STAMP_NAME).symlink_to(tmp_path / "nowhere")
    assert not (tmp_path / STAMP_NAME).exists() and (tmp_path / STAMP_NAME).is_symlink()

    assert paths.next_run_name(tmp_path) == f"{STAMP_NAME}-2"
    d = paths.new_run_dir(tmp_path)
    assert d.name == f"{STAMP_NAME}-2" and d.is_dir() and not d.is_symlink()
    assert (tmp_path / STAMP_NAME).is_symlink(), "symlink gãy phải còn nguyên, không bị ghi đè"
