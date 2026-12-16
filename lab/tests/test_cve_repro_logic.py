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


from lab.cve.reproductions import bouncy_castle, pyca_cryptography


# ---- Bouncy Castle (CVE-2015-7940): invalid-curve ECDH ----
def test_bouncy_interpret_vuln():
    assert bouncy_castle.interpret({"invalid_accepted": True}) is True


def test_bouncy_interpret_patched():
    assert bouncy_castle.interpret({"invalid_accepted": False}) is False


def test_bouncy_attempt_blocked_on_runner_error(tmp_path):
    out = bouncy_castle.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


# ---- pyca/cryptography (CVE-2026-26007): SECT missing subgroup check ----
def test_pyca_interpret_vuln():
    assert pyca_cryptography.interpret({"curve_supported": True, "small_order_point_accepted": True}) is True


def test_pyca_interpret_patched():
    assert pyca_cryptography.interpret({"curve_supported": True, "small_order_point_accepted": False}) is False


def test_pyca_interpret_unsupported_curve_not_vuln():
    # If the SECT curve isn't supported at all, we cannot claim the vulnerability.
    assert pyca_cryptography.interpret({"curve_supported": False, "small_order_point_accepted": False}) is False


def test_pyca_attempt_blocked_on_runner_error(tmp_path):
    out = pyca_cryptography.attempt(tmp_path, runner=_raising_runner)
    assert out.get("error")
    assert out.get("ok") is not True


from lab.cve.dossier import make_dossier
from lab.cve.catalog import CATALOG
from lab.cve.reproductions import openssl_timing, putty_p521


def _meta_for(cve):
    return next(m for m in CATALOG if m.cve == cve)


def test_putty_summarize_logic():
    assert putty_p521.summarize(42, 42) is True
    assert putty_p521.summarize(None, 42) is False
    assert putty_p521.summarize(7, 42) is False


def test_putty_class_caps_at_partially_reproduced():
    # Even a successful class-level recovery must not reach "reproduced".
    meta = _meta_for("CVE-2024-31497")
    d = make_dossier(
        meta,
        attempt={"tier": "class_synthetic", "ok": True},
        evidence={"kind": "class_synthetic", "notes": "P-521 9-bit nonce bias recovered via HNP (synthetic)"},
    )
    assert d["status"] == "partially_reproduced"


def test_openssl_is_literature_only():
    from lab.track_f.environment import describe_timing_host

    out = openssl_timing.attempt()
    assert out["tier"] == "literature_only" and out["ok"] is False
    # The host flag is REPORTED from this host (the author's arm64 machine, an x86_64 CI runner, ...), never
    # assumed false: being "suitable" does not make this module measure anything.
    assert out["host_suitable_for_cve_timing"] is describe_timing_host()["host_suitable_for_cve_timing"]
    assert out["host_suitable_for_cve_timing"] in (True, False)
    meta = _meta_for("CVE-2024-13176")
    d = make_dossier(meta, attempt=out, evidence={"kind": "none", "notes": out["reason"]})
    assert d["status"] == "literature_only"


# ---- pyca class demo must be a real measurement, not a hardcoded boolean ----
def test_pyca_receiver_subgroup_logic():
    # a receiver WITHOUT a subgroup check accepts any on-curve point;
    # a receiver WITH the check rejects a point whose order != the group order.
    assert pyca_cryptography._receiver_accepts(order=3, main_order=1000003, subgroup_check=False) is True
    assert pyca_cryptography._receiver_accepts(order=3, main_order=1000003, subgroup_check=True) is False
    assert pyca_cryptography._receiver_accepts(order=1000003, main_order=1000003, subgroup_check=True) is True


def test_pyca_class_demo_is_derived():
    demo = pyca_cryptography._class_demo()
    assert demo["class_ok"] is True
    # derived from both arms running on a genuinely small-order point
    assert demo["unchecked_accepts"] is True
    assert demo["checked_rejects"] is True
    assert demo["small_order"] < demo["main_order"]
