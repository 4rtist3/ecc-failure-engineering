"""Fault parameters per deployment profile (deploy/profiles/<profile>.yaml).

This is the single switch an operator edits: each per-track profile (D_missing_validation,
E_nonce_bias, F_vulnerable_build, G_weak_policy) switches EXACTLY ONE control OFF, fixed.yaml has
all controls ON, standard.yaml is the shipped configuration. Control IDs follow Proposal 7.8:
SEC-C01 point validation, SEC-N01 signer nonce, SEC-F01 constant-time, SEC-V01 verifier policy
(SEC-L01 Router nonce/domain and SEC-E01 manifest/hash/truth isolation are never lab faults). Targets (receiver, signer, verifier,
timing build) read these values; attacks never do — the same solver, corpus, seed and budget is
replayed against both sides, so a before/after difference can only come from the parameter change.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PROFILES_DIR = ROOT / "deploy" / "profiles"
PROFILES = ("standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy")
NONCES = ("deterministic", "msb_zero")
BUILDS = ("vuln", "fixed")


@dataclass(frozen=True)
class ReceiverParams:
    validate_point: bool


@dataclass(frozen=True)
class SignerParams:
    nonce: str
    zero_msb_bits: int
    curve: str
    samples: int


@dataclass(frozen=True)
class VerifierParams:
    enforce_low_s: bool
    check_range: bool


@dataclass(frozen=True)
class TimingParams:
    build: str


@dataclass(frozen=True)
class FaultParams:
    profile: str
    receiver: ReceiverParams
    signer: SignerParams
    verifier: VerifierParams
    timing: TimingParams
    disabled_controls: tuple[str, ...]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["disabled_controls"] = list(self.disabled_controls)
        return d

    def weak(self) -> set[str]:
        """Controls that are switched OFF by these values (derived, never trusted from the file)."""
        off = set()
        if not self.receiver.validate_point:
            off.add("SEC-C01")
        if self.signer.nonce != "deterministic":
            off.add("SEC-N01")
        if not (self.verifier.enforce_low_s and self.verifier.check_range):
            off.add("SEC-V01")
        if self.timing.build != "fixed":
            off.add("SEC-F01")
        return off


def controls_off(doc: dict) -> set[str]:
    p = FaultParams(
        profile=str(doc.get("profile")),
        receiver=ReceiverParams(validate_point=bool(doc["receiver"]["validate_point"])),
        signer=SignerParams(nonce=str(doc["signer"]["nonce"]), zero_msb_bits=int(doc["signer"]["zero_msb_bits"]),
                            curve=str(doc["signer"]["curve"]), samples=int(doc["signer"]["samples"])),
        verifier=VerifierParams(enforce_low_s=bool(doc["verifier"]["enforce_low_s"]), check_range=bool(doc["verifier"]["check_range"])),
        timing=TimingParams(build=str(doc["timing"]["build"])),
        disabled_controls=(),
    )
    return p.weak()


def parse_profile(doc: dict, *, name: str) -> FaultParams:
    if doc.get("profile") != name:
        raise ValueError(f"profile file says {doc.get('profile')!r} but is loaded as {name!r}")
    r, s, v, t = doc.get("receiver"), doc.get("signer"), doc.get("verifier"), doc.get("timing")
    if not all(isinstance(x, dict) for x in (r, s, v, t)):
        raise ValueError("profile needs receiver/signer/verifier/timing sections")
    if s.get("nonce") not in NONCES:
        raise ValueError(f"signer.nonce must be one of {NONCES}")
    if s.get("nonce") == "deterministic" and int(s.get("zero_msb_bits", 0)) != 0:
        raise ValueError("a deterministic nonce cannot declare zero_msb_bits > 0")
    if not (0 <= int(s.get("zero_msb_bits", -1)) <= 32) or int(s.get("samples", 0)) <= 0 or not s.get("curve"):
        raise ValueError("signer.zero_msb_bits in [0,32], samples > 0 and curve are required")
    if t.get("build") not in BUILDS:
        raise ValueError(f"timing.build must be one of {BUILDS}")
    for section, key in (("receiver", "validate_point"), ("verifier", "enforce_low_s"), ("verifier", "check_range")):
        if not isinstance(doc[section].get(key), bool):
            raise ValueError(f"{section}.{key} must be true/false")
    declared = doc.get("disabled_controls")
    if not isinstance(declared, list) or not all(isinstance(c, str) for c in declared):
        raise ValueError("disabled_controls must be a list of control IDs")
    p = FaultParams(
        profile=name,
        receiver=ReceiverParams(validate_point=r["validate_point"]),
        signer=SignerParams(nonce=s["nonce"], zero_msb_bits=int(s["zero_msb_bits"]), curve=str(s["curve"]), samples=int(s["samples"])),
        verifier=VerifierParams(enforce_low_s=v["enforce_low_s"], check_range=v["check_range"]),
        timing=TimingParams(build=t["build"]),
        disabled_controls=tuple(sorted(set(declared))),
    )
    derived = p.weak()
    if set(p.disabled_controls) != derived:
        raise ValueError(f"disabled_controls {sorted(p.disabled_controls)} do not match the values (derived: {sorted(derived)})")
    return p


def load_profile(name: str, profiles_dir: Path = PROFILES_DIR) -> FaultParams:
    if name not in PROFILES:
        raise ValueError(f"profile must be one of {PROFILES}; got {name!r}")
    return parse_profile(yaml.safe_load((profiles_dir / f"{name}.yaml").read_text()), name=name)
