"""Pure-logic tests for CVE reproductions: no network, no Docker. The `interpret` functions
decide whether observed behavior is the vulnerability; `attempt(runner=...)` is exercised
with an injected runner that raises, to prove failures become `blocked`, never `reproduced`.
"""

import pytest

from lab.cve.reproductions import go_jose, node_forge


def _raising_runner(*a, **k):
    raise RuntimeError("no network / docker")


# ---- node-forge (CVE-2026-33895): Ed25519 accepts S >= L ----
def test_node_forge_interpret_vuln():
    assert node_forge.interpret({"valid_accepts": True, "s_plus_l_accepts": True}) is True


def test_node_forge_interpret_patched():
    assert node_forge.interpret({"valid_accepts": True, "s_plus_l_accepts": False}) is False


def test_node_forge_attempt_blocked_on_runner_error(tmp_path):
    out = node_forge.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


# ---- go-jose (CVE-2016-9121): ECDH-ES accepts off-curve point ----
def test_go_jose_interpret_vuln():
    # vulnerable: the invalid (off-curve) point was NOT rejected
    assert go_jose.interpret({"invalid_point_rejected": False}) is True


def test_go_jose_interpret_patched():
    assert go_jose.interpret({"invalid_point_rejected": True}) is False


def test_go_jose_attempt_blocked_on_runner_error(tmp_path):
    out = go_jose.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True
