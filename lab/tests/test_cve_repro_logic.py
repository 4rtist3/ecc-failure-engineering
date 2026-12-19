"""Pure-logic tests for CVE reproductions: no network, no Docker. The `interpret` functions
decide whether observed behavior is the vulnerability; `attempt(runner=...)` is exercised
with an injected runner that raises, to prove failures become `blocked`, never `reproduced`.
"""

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


def test_openssl_matches_committed_detection_record():
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    rec = json.loads((root / "data/public-corpus/D6/openssl-cve-2024-13176-timing.json").read_text())["record"]
    out = openssl_timing.attempt()
    # A real OpenSSL pair was timed at detection level (null result); the dossier must reflect that
    # measurement instead of claiming "not measured", yet it must not claim the CVE was reproduced.
    assert out["tier"] == "real_build" and out["ok"] is False
    assert out["host_suitable_for_cve_timing"] is rec["host_suitable_for_cve_timing"]
    assert out["measurement"]["record"] == "data/public-corpus/D6/openssl-cve-2024-13176-timing.json"
    assert out["measurement"]["detectable"] is False
    assert out["measurement"]["key_extraction_attempted"] is False
    meta = _meta_for("CVE-2024-13176")
    d = make_dossier(meta, attempt=out, evidence={"kind": "real_build", "notes": out["reason"]})
    assert d["status"] == "blocked"


def test_openssl_without_record_stays_literature_only(tmp_path):
    from lab.track_f.environment import describe_timing_host

    out = openssl_timing.attempt(record_path=tmp_path / "missing.json")
    assert out["tier"] == "literature_only" and out["ok"] is False
    assert out["host_suitable_for_cve_timing"] is describe_timing_host()["host_suitable_for_cve_timing"]
    meta = _meta_for("CVE-2024-13176")
    d = make_dossier(meta, attempt=out, evidence={"kind": "none", "notes": out["reason"]})
    assert d["status"] == "literature_only"


# ---- pyca class demo must be a real measurement, not a hardcoded boolean ----
def test_pyca_receivers_decide_differently_on_a_small_order_point():
    """The two REAL Track-D receivers, run on a genuine small-order point, must disagree.

    This is the property the class demo derives its verdict from. It used to be asserted against a
    helper that never looked at the point (and so could not fail); now it is the receivers themselves.
    """
    from lab.common.invalid_curve import small_order_points
    from lab.track_d.oracle import EcdhOracle

    P, order, _curve = small_order_points(60)[0]
    d = 0x5EEDC0DE
    assert EcdhOracle(d, validate=False).query(P, d % order) is True   # no subgroup check -> answers
    assert EcdhOracle(d, validate=True).query(P, d % order) is False   # subgroup check -> refuses


def test_pyca_class_demo_is_derived():
    from lab.common.invalid_curve import TARGET, classify_point

    demo = pyca_cryptography._class_demo()
    assert demo["class_ok"] is True
    # derived from both arms running on a genuinely small-order point
    assert demo["unchecked_accepts"] is True
    assert demo["checked_accepts"] is False
    assert demo["checked_rejects"] is True
    # the point really is a small-order point of an invalid curve, not a point of the target group
    assert demo["small_order"] > 1
    assert classify_point(TARGET, tuple(demo["point"])) == "invalid_subgroup"


def test_putty_interpret_is_the_bias_decision_not_the_lattice():
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": True}) is True
    # a lattice miss is bonus evidence, never a failed reproduction of the class
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": True, "p521_recovered": False}) is True
    assert putty_p521.interpret({"p521_bias_enforced_by_construction": False, "p521_recovered": True}) is False
    assert putty_p521.interpret({}) is False


def test_openssl_interpret_needs_a_detectable_difference_and_a_recovered_key():
    assert openssl_timing.interpret({"detectable": True, "key_recovered": True}) is True
    assert openssl_timing.interpret({"detectable": True, "key_recovered": False}) is False  # detection only
    assert openssl_timing.interpret({"detectable": False, "key_recovered": True}) is False
    assert openssl_timing.interpret({}) is False


def test_every_reproduction_module_exposes_the_package_contract():
    """`lab/cve/reproductions/__init__.py` promises a pure `interpret(observed)->bool` and an
    `attempt(...)` per module; a new module that skips the decision function must fail here."""
    import importlib
    import pkgutil

    import lab.cve.reproductions as pkg

    names = [m.name for m in pkgutil.iter_modules(pkg.__path__) if not m.name.startswith("_")]
    assert names, "no reproduction module found"
    for name in names:
        mod = importlib.import_module(f"{pkg.__name__}.{name}")
        assert callable(getattr(mod, "interpret", None)), f"{name} has no interpret(observed)"
        assert callable(getattr(mod, "attempt", None)), f"{name} has no attempt(...)"
