"""Regression guard: standalone `make db-up` must stay valid and host-reachable on 127.0.0.1:55432."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _compose(name):
    return yaml.safe_load((ROOT / "deploy" / "compose" / name).read_text())


def test_db_dev_override_publishes_loopback_55432():
    ports = _compose("db.dev.yml")["services"]["db"]["ports"]
    assert "127.0.0.1:55432:5432" in [str(p) for p in ports]
    assert "app" in _compose("db.dev.yml")["networks"]


def test_prod_db_stays_internal():
    db = _compose("db.yml")["services"]["db"]
    assert "app" in db["networks"]
    assert not db.get("ports"), "db.yml must not publish a host port (prod stays internal)"


def test_make_db_targets_use_dev_override():
    mk = (ROOT / "Makefile").read_text()
    for target in ("db-up", "db-down"):
        m = re.search(rf"^{target}:\n((?:\t.*\n)+)", mk, re.M)
        assert m, target
        assert "-f deploy/compose/db.yml" in m.group(1), target
        assert "-f deploy/compose/db.dev.yml" in m.group(1), target
