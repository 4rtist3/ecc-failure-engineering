"""Fault parameters are the single switch: one file per profile, checked for consistency."""

import pytest

from lab.common.faults import PROFILES, load_profile, parse_profile


def test_three_profiles_load_and_standard_equals_fixed_values():
    p = {n: load_profile(n) for n in PROFILES}
    assert p["standard"].to_dict()["receiver"] == p["fixed"].to_dict()["receiver"]
    assert p["standard"].weak() == set() and p["fixed"].weak() == set()
    assert p["vulnerable"].weak() == {"SEC-C01", "SEC-E01", "SEC-L01", "SEC-F01"}  # D, E, G, F
    assert p["vulnerable"].receiver.validate_point is False and p["fixed"].receiver.validate_point is True


def test_vulnerable_switches_every_track_fault_on_and_fixed_off():
    v, f = load_profile("vulnerable"), load_profile("fixed")
    # D: invalid-curve oracle   E: biased nonce   G: malleable signatures   F: variable-time build
    assert (v.receiver.validate_point, f.receiver.validate_point) == (False, True)
    assert (v.signer.zero_msb_bits, f.signer.zero_msb_bits) == (8, 0)
    assert (v.verifier.enforce_low_s, f.verifier.enforce_low_s) == (False, True)
    assert (v.timing.build, f.timing.build) == ("vuln", "fixed")


def _doc():
    import yaml
    from lab.common.faults import PROFILES_DIR
    return yaml.safe_load((PROFILES_DIR / "vulnerable.yaml").read_text())


def test_file_cannot_lie_about_disabled_controls():
    doc = _doc()
    doc["disabled_controls"] = ["SEC-C01"]  # claims only one control is off
    with pytest.raises(ValueError, match="do not match"):
        parse_profile(doc, name="vulnerable")


def test_changing_the_parameter_changes_the_derived_controls():
    """The edit an operator makes: receiver.validate_point false → true removes SEC-C01."""
    doc = _doc()
    doc["receiver"]["validate_point"] = True
    doc["disabled_controls"] = ["SEC-E01", "SEC-L01", "SEC-F01"]
    assert parse_profile(doc, name="vulnerable").weak() == {"SEC-E01", "SEC-L01", "SEC-F01"}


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
        parse_profile(doc, name="vulnerable")


def test_unknown_profile_rejected():
    with pytest.raises(ValueError):
        load_profile("evil")
