"""Fault parameters are the single switch: one file per profile, checked for consistency."""

import pytest

from lab.common.faults import PROFILES, load_profile, parse_profile


FAULT_PROFILES = {
    "D_missing_validation": "SEC-C01",
    "E_nonce_bias": "SEC-N01",
    "F_vulnerable_build": "SEC-F01",
    "G_weak_policy": "SEC-V01",
}


def test_profiles_load_and_standard_equals_fixed_values():
    p = {n: load_profile(n) for n in PROFILES}
    assert set(PROFILES) == {"standard", "fixed", *FAULT_PROFILES}
    assert p["standard"].to_dict()["receiver"] == p["fixed"].to_dict()["receiver"]
    assert p["standard"].weak() == set() and p["fixed"].weak() == set()


def test_each_fault_profile_disables_exactly_one_control():
    for name, control in FAULT_PROFILES.items():
        weak = load_profile(name).weak()
        assert len(weak) == 1 and weak == {control}, name
        assert load_profile(name).disabled_controls == (control,)


def test_control_ids_match_proposal():
    assert load_profile("E_nonce_bias").weak() == {"SEC-N01"}
    assert "SEC-E01" not in load_profile("E_nonce_bias").weak()
    assert load_profile("G_weak_policy").weak() == {"SEC-V01"}
    assert load_profile("F_vulnerable_build").weak() == {"SEC-F01"}
    assert load_profile("D_missing_validation").weak() == {"SEC-C01"}
    for name in PROFILES:  # SEC-L01 (Router nonce/domain) and SEC-E01 are never faults here
        assert not ({"SEC-L01", "SEC-E01"} & load_profile(name).weak())


def test_no_vulnerable_profile():
    assert "vulnerable" not in PROFILES
    with pytest.raises(ValueError):
        load_profile("vulnerable")


def test_each_fault_profile_flips_its_own_parameter():
    d, e = load_profile("D_missing_validation"), load_profile("E_nonce_bias")
    f, g = load_profile("F_vulnerable_build"), load_profile("G_weak_policy")
    assert d.receiver.validate_point is False
    assert (e.signer.nonce, e.signer.zero_msb_bits) == ("msb_zero", 8)
    assert f.timing.build == "vuln"
    assert g.verifier.enforce_low_s is False


def _doc():
    import yaml
    from lab.common.faults import PROFILES_DIR
    return yaml.safe_load((PROFILES_DIR / "D_missing_validation.yaml").read_text())


def test_file_cannot_lie_about_disabled_controls():
    doc = _doc()
    doc["disabled_controls"] = []  # claims nothing is off while validate_point is false
    with pytest.raises(ValueError, match="do not match"):
        parse_profile(doc, name="D_missing_validation")


def test_changing_the_parameter_changes_the_derived_controls():
    """The edit an operator makes: receiver.validate_point false → true removes SEC-C01."""
    doc = _doc()
    doc["receiver"]["validate_point"] = True
    doc["disabled_controls"] = []
    assert parse_profile(doc, name="D_missing_validation").weak() == set()
    doc["signer"].update(nonce="msb_zero", zero_msb_bits=8)
    doc["disabled_controls"] = ["SEC-N01"]
    assert parse_profile(doc, name="D_missing_validation").weak() == {"SEC-N01"}


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(profile="fixed"),
    lambda d: d["signer"].update(nonce="random"),
    lambda d: d["signer"].update(nonce="deterministic", zero_msb_bits=4),
    lambda d: d["timing"].update(build="fast"),
    lambda d: d["verifier"].update(enforce_low_s="no"),
    lambda d: d.pop("receiver"),
])
def test_invalid_profiles_are_rejected(mutate):
    doc = _doc()
    mutate(doc)
    with pytest.raises((ValueError, KeyError)):
        parse_profile(doc, name="D_missing_validation")


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        load_profile("evil")


def test_sec_v01_follows_enforce_low_s_only():
    """`check_range` is not a knob: the deployed recovery primitive always rejects r, s ∉ [1, n−1]."""
    for name in PROFILES:
        assert load_profile(name).verifier.check_range is True
    doc = _doc()
    doc["receiver"]["validate_point"] = True
    doc["verifier"]["enforce_low_s"] = False
    doc["disabled_controls"] = ["SEC-V01"]
    assert parse_profile(doc, name="D_missing_validation").weak() == {"SEC-V01"}


def test_a_profile_cannot_declare_a_control_the_code_still_enforces():
    """The two refusals the deployed backend also makes (services/backend/src/faults.ts)."""
    doc = _doc()
    doc["verifier"]["check_range"] = False
    with pytest.raises(ValueError, match="check_range"):
        parse_profile(doc, name="D_missing_validation")
    doc = _doc()
    doc["signer"].update(nonce="msb_zero", zero_msb_bits=0)  # a 0-bit bias is a deterministic nonce
    doc["disabled_controls"] = ["SEC-N01"]
    with pytest.raises(ValueError, match="zero_msb_bits"):
        parse_profile(doc, name="D_missing_validation")
