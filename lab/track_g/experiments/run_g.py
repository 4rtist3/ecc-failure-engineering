"""Track G G05: run the mutation corpus through the lax policy (before) and the strict EVM
policy (fixed), and report which rejections the fix closed and whether any valid control
regressed. The strict policy adds low-s, range and message-binding; replay is prevented by the
order nonce / orderHash on-chain (see contracts/test/trackg/Replay.t.sol).
"""

import json

from lab.common.paths import new_run_dir
from datetime import UTC, datetime
from pathlib import Path

from lab.track_g.adapters import lax_evm, profile_evm, strict_evm
from lab.track_g.evaluator.acceptance import matrix
from lab.track_g.mutations.gen_mutations import generate


def run_policy(profile: str, runs_root: Path | None = None) -> dict:
    """One verifier policy only (Proposal 7.10); the policy values come from deploy/profiles/<profile>.yaml.
    `accepted_invalid` lists fixtures the policy should have rejected but accepted (expected_policy=reject)."""
    from lab.common.faults import load_profile

    par = load_profile(profile)
    fx = generate()
    rows = matrix(fx, {profile: (lambda f, _p=par: profile_evm(f, enforce_low_s=_p.verifier.enforce_low_s, check_range=_p.verifier.check_range))})
    expected = {f["id"]: f["expected_policy"] for f in fx}
    accepted_invalid = sorted(r["fixture_id"] for r in rows if expected[r["fixture_id"]] == "reject" and r["verdict"] == "accept")
    regressed = sorted(r["fixture_id"] for r in rows if expected[r["fixture_id"]] == "accept" and r["verdict"] != "accept")
    out = {"profile": profile, "policy": f"low_s={par.verifier.enforce_low_s} range={par.verifier.check_range}", "rows": rows,
           "accepted_invalid": accepted_invalid, "regressions": regressed,
           "note": "Ed25519 fixtures are adapter-level only; the EVM Router policy is secp256k1"}
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-g")
        (out_dir / "before_after.json").write_text(json.dumps(out, indent=2) + "\n")
        out["run_dir"] = str(out_dir)
    return out


def before_after(runs_root: Path | None = None) -> dict:
    fx = generate()
    before = matrix(fx, {"lax": lax_evm})
    fixed = matrix(fx, {"strict": strict_evm})
    bmap = {r["fixture_id"]: r["verdict"] for r in before}
    fmap = {r["fixture_id"]: r["verdict"] for r in fixed}
    expected = {f["id"]: f["expected_policy"] for f in fx}
    closed = sorted(i for i in fmap if bmap[i] == "accept" and fmap[i] == "reject")
    regressions = sorted(i for i in fmap if expected[i] == "accept" and fmap[i] != "accept")
    out = {"before": before, "fixed": fixed, "closed": closed, "regressions": regressions}
    if runs_root is not None:
        out_dir = new_run_dir(runs_root / "track-g")
        (out_dir / "before_after.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(json.dumps(before_after(REPO_ROOT / "runs"), indent=2))
