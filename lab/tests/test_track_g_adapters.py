"""Task 10 — Track G verifier adapters and acceptance matrix."""

import inspect

import pytest

from lab.track_g.adapters import ed25519_na, lax_evm, run_adapter, strict_evm
from lab.track_g.evaluator.acceptance import matrix
from lab.track_g.mutations.gen_mutations import generate


def _one(cls):
    return next(f for f in generate() if f["class"] == cls)


def test_strict_rejects_high_s_lax_accepts():
    m = _one("malleable")
    assert strict_evm(m) == "reject"
    assert lax_evm(m) == "accept"


def test_valid_accepted_by_both():
    v = _one("valid")
    assert strict_evm(v) == "accept"
    assert lax_evm(v) == "accept"


def test_range_and_field_rejected_by_strict():
    assert strict_evm(_one("range")) == "reject"
    assert strict_evm(_one("field")) == "reject"
    assert strict_evm(_one("encoding")) == "reject"
    assert strict_evm(_one("length")) == "reject"


def test_crash_maps_to_error_not_reject():
    def boom(_):
        raise RuntimeError("x")

    assert run_adapter(boom, {}) == "error"


def test_ed25519_is_n_a_for_secp256k1_input():
    assert ed25519_na(_one("valid")) == "n_a"


def test_matrix_has_four_verdict_vocabulary():
    rows = matrix(generate(), {"strict": strict_evm, "lax": lax_evm, "ed25519": ed25519_na})
    assert {r["verdict"] for r in rows} <= {"accept", "reject", "error", "n_a"}
    assert len(rows) == 3 * len(generate())


# ---- SEC-V01: one control, two enforcement points (order verifier + JWT verifier) ----------------
import json
import os
from pathlib import Path

from lab.common.faults import PROFILES, load_profile
from lab.corpus.d5_verification import build_d5
from lab.track_g.adapters import jwt_es256_policy

_ROOT = Path(__file__).resolve().parents[2]


def _jwt(cls):
    return next(f for f in build_d5()["fixtures"] if f["scheme"] == "jwt-es256" and f["class"] == cls)


def test_sec_v01_covers_order_and_jwt():
    from lab.track_g.adapters import profile_evm

    order_hi = _one("malleable")
    jwt_hi = _jwt("non_canonical")
    jwt_ok = _jwt("valid")
    for name in PROFILES:
        p = load_profile(name)
        v = p.verifier
        order = profile_evm(order_hi, enforce_low_s=v.enforce_low_s)
        jwt = jwt_es256_policy(jwt_hi, enforce_low_s=v.enforce_low_s)
        sec_v01_off = "SEC-V01" in p.weak()
        # one flag loosens BOTH verifiers, or neither
        assert (order == "accept") == sec_v01_off, name
        assert (jwt == "accept") == sec_v01_off, name
        # a genuine canonical token stays accepted everywhere
        assert jwt_es256_policy(jwt_ok, enforce_low_s=v.enforce_low_s) == "accept"
    assert load_profile("G_weak_policy").weak() == {"SEC-V01"}
    assert load_profile("standard").weak() == set() == load_profile("fixed").weak()


def test_alg_confusion_and_expired_rejected_even_when_weak():
    # SEC-V01 off loosens ONLY the canonical-signature check; pinned alg and exp stay on.
    for cls in ("alg_confusion", "expired"):
        assert jwt_es256_policy(_jwt(cls), enforce_low_s=False) == "reject"
        assert jwt_es256_policy(_jwt(cls), enforce_low_s=True) == "reject"


def test_range_check_is_not_a_profile_knob():
    """No profile can accept an out-of-range scalar: the deployed primitive rejects them always."""
    from lab.track_g.adapters import profile_evm

    out_of_range = _one("range")
    assert strict_evm(out_of_range) == "reject" and lax_evm(out_of_range) == "reject"
    for name in PROFILES:
        v = load_profile(name).verifier
        assert v.check_range is True
        assert profile_evm(out_of_range, enforce_low_s=v.enforce_low_s) == "reject"
    assert "check_range" not in inspect.signature(profile_evm).parameters


def test_ed25519_missing_dependency_is_an_error_not_a_reject(monkeypatch):
    """A verdict must never be fabricated from a missing library."""
    import sys

    from lab.track_g.adapters import ed25519_strict

    fx = next(f for f in build_d5()["fixtures"] if f["scheme"] == "ed25519")
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.ed25519", None)
    with pytest.raises(ImportError):
        ed25519_strict(fx)
    assert run_adapter(ed25519_strict, fx) == "error"


def test_ed25519_na_rejects_an_ed25519_fixture():
    """`ed25519_na` is the EVM verifier's answer: it cannot verify Ed25519, so it rejects it.

    `build_d5` only calls it from its `else` branch (fixtures that are neither ed25519 nor jwt-es256), so
    the `reject` arm is unreachable from the committed corpus and is pinned here by a direct call.
    """
    fx = next(f for f in build_d5()["fixtures"] if f["scheme"] == "ed25519")
    assert fx["scheme"] == "ed25519"
    assert ed25519_na(fx) == "reject"
    assert ed25519_na(_one("valid")) == "n_a"  # a secp256k1 fixture: this adapter does not apply


def test_d5_has_jwt_es256_cases():
    d5 = build_d5()
    jwt = [f for f in d5["fixtures"] if f["scheme"] == "jwt-es256"]
    assert {f["class"] for f in jwt} == {"valid", "non_canonical", "alg_confusion", "expired"}
    rows = {(r["fixture_id"], r["adapter"]): r for r in d5["matrix"] if r["scheme"] == "jwt-es256"}
    for f in jwt:
        assert rows[(f["id"], "jwt_es256_strict")]["actual"] == f["expected_policy"]
        assert rows[(f["id"], "jwt_es256_strict")]["expected"] == f["expected_policy"]
    nc = _jwt("non_canonical")
    assert rows[(nc["id"], "jwt_es256_weak")]["actual"] == "accept"  # the SEC-V01-off differential
    assert rows[(nc["id"], "jwt_es256_weak")]["expected"] == "accept" and rows[(nc["id"], "jwt_es256_weak")]["match"] is True
    assert rows[(nc["id"], "jwt_es256_strict")]["actual"] == "reject"
    # other classes are rejected by the weak policy too, and that is the recorded expectation
    for f in jwt:
        if f["class"] != "non_canonical":
            assert rows[(f["id"], "jwt_es256_weak")]["expected"] == f["expected_policy"]


def _diff_paths(a, b, p=""):
    """Paths of every leaf that differs between two JSON values."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = set()
        for k in set(a) | set(b):
            if k not in a or k not in b:
                out.add(f"{p}{k}")
            else:
                out |= _diff_paths(a[k], b[k], f"{p}{k}.")
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return set().union(*(_diff_paths(x, y, f"{p}{i}.") for i, (x, y) in enumerate(zip(a, b)))) if a else set()
    return set() if a == b else {p.rstrip(".")}


def test_d5_rows_carry_library_version():
    d5 = build_d5()
    for f in d5["fixtures"]:
        assert f.get("library") and f.get("version"), f["id"]
    for r in d5["matrix"]:
        assert r.get("library") and r.get("version"), r
    # The committed artifact is a fresh regeneration. Library VERSION strings are the only environment-dependent
    # fields (pyca from the interpreter env, `openssl` from PATH): they may differ on a host with another toolchain,
    # and inside the lab image (ECCLAB_IMAGE, the environment the artifact is produced in) nothing may differ.
    # Any other difference is a stale artifact -> fail.
    committed = json.loads((_ROOT / "data/public-corpus/D5/verification.json").read_text())
    regenerated = json.loads(json.dumps(d5))
    diffs = _diff_paths(committed, regenerated)
    stale = sorted(p for p in diffs if not p.endswith(".version"))
    assert not stale, f"committed D5 artifact is stale (regenerate with `python -m lab.corpus.d5_verification`): {stale[:10]}"
    if os.environ.get("ECCLAB_IMAGE"):
        assert not diffs, f"in the lab image the committed artifact must match exactly: {sorted(diffs)[:10]}"


# ---- Task 15: five-library cross-library differential --------------------------------------------------
FIVE = ["pyca", "secp256k1_ref", "openssl", "bouncycastle", "node_forge"]

from lab.track_g.adapters.differential import bouncycastle_available, openssl_version

# The openssl column comes from the `openssl` CLI on PATH and the bouncycastle column from the ecclab/bc
# image (or the committed BC run log): on a host that has neither, the adapters answer N/A *with a reason*
# and there is no verdict to compare, so these two tests SKIP (with the reason) instead of failing on a
# host dependency nobody documented. Everything host-independent is still asserted before the skip.
_NEED_OPENSSL = "no `openssl` binary on PATH: lab.track_g.adapters.differential.openssl() answers N/A here"


def test_differential_runs_five_libraries():
    d5 = build_d5()
    assert [l["name"] for l in d5["libraries"]] == FIVE
    for l in d5["libraries"]:
        assert l["version"] and l["how_run"]
    for r in d5["matrix"]:
        assert list(r["library_verdicts"]) == FIVE, r  # all five columns on every row, none dropped
        for lib, v in r["library_verdicts"].items():
            assert v in {"accept", "reject", "error", "N/A"}, (r["fixture_id"], lib, v)
            if v == "N/A":  # N/A is never silent
                assert r["library_na_reasons"][lib], (r["fixture_id"], lib)
    by_fx = {r["fixture_id"]: r["library_verdicts"] for r in d5["matrix"]}
    # in-repo secp256k1 genuinely cannot verify Ed25519 / P-256 JWT: N/A, not a fake verdict
    assert by_fx["G-ed25519-valid-0"]["secp256k1_ref"] == "N/A"
    assert by_fx["G-jwt-valid-0"]["secp256k1_ref"] == "N/A"
    # node-forge 1.3.3 has no ECDSA verifier: N/A on secp256k1/JWT, real verdicts on Ed25519
    assert by_fx["G-valid-0"]["node_forge"] == "N/A"
    assert by_fx["G-jwt-valid-0"]["node_forge"] == "N/A"
    assert by_fx["G-ed25519-valid-0"]["node_forge"] == "accept"
    assert by_fx["G-ed25519-noncanon-0"]["node_forge"] == "accept"  # vulnerable 1.3.3: a real differential finding
    # From here on every assertion needs a REAL verdict from pyca, openssl and bouncycastle.
    if openssl_version() is None:
        pytest.skip(_NEED_OPENSSL)
    if not bouncycastle_available(d5["fixtures"]):
        pytest.skip("no ecclab/bc image and no committed BC run log covering every fixture: "
                    "differential.bouncycastle() answers N/A here")
    # the other libraries actually ran (no blanket N/A, no error)
    for fx, v in by_fx.items():
        for lib in ("pyca", "openssl", "bouncycastle"):
            assert v[lib] in {"accept", "reject"}, (fx, lib, v[lib])
    # canonical valid signatures are accepted by every library that supports them
    for fx in ("G-valid-0", "G-ed25519-valid-0", "G-jwt-valid-0"):
        assert {v for v in by_fx[fx].values() if v != "N/A"} == {"accept"}, fx
    # non-canonical Ed25519 (S+L): the strict libraries reject; node-forge 1.3.3 accepts (CVE-2026-33895 class)
    assert {by_fx["G-ed25519-noncanon-0"][l] for l in ("pyca", "openssl", "bouncycastle")} == {"reject"}
    # jwt high-s: raw ECDSA libraries accept it -- the reject lives in the verifier policy, not the library
    assert {by_fx["G-jwt-noncanon-0"][l] for l in ("pyca", "openssl", "bouncycastle")} == {"accept"}


def test_unsupported_cell_is_na_with_reason():
    from lab.track_g.adapters.differential import differential

    ed = next(f for f in build_d5()["fixtures"] if f["scheme"] == "ed25519")
    cells = differential(ed)
    assert cells["secp256k1_ref"]["verdict"] == "N/A" and cells["secp256k1_ref"]["reason"]
    assert cells["pyca"]["verdict"] == "accept"


@pytest.mark.skipif(openssl_version() is None, reason=_NEED_OPENSSL)
def test_openssl_adapter_matches_pyca_on_secp256k1_mutations():
    from lab.track_g.adapters.differential import openssl, pyca

    for f in build_d5()["fixtures"]:
        if f["scheme"] == "secp256k1":
            assert openssl(f)[0] == pyca(f)[0], f["id"]
