"""Track G G05: run the mutation corpus through the lax policy (before) and the strict EVM
policy (fixed), and report which rejections the fix closed and whether any valid control
regressed. The strict policy adds low-s, range and message-binding; replay is prevented by the
order nonce / orderHash on-chain (see contracts/test/trackg/Replay.t.sol).
"""

import json
from datetime import UTC, datetime
from pathlib import Path

from lab.track_g.adapters import lax_evm, strict_evm
from lab.track_g.evaluator.acceptance import matrix
from lab.track_g.mutations.gen_mutations import generate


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
        out_dir = runs_root / "track-g" / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "before_after.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


if __name__ == "__main__":
    from lab.common.environment import REPO_ROOT

    print(json.dumps(before_after(REPO_ROOT / "runs"), indent=2))
