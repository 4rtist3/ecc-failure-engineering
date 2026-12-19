"""The Topic 14 loop in one command: `make cycle TRACK=D`.

1. attack the per-track FAULT target (deploy/profiles/<PROFILE_TRACK[track]>.yaml — exactly one control off)
2. switch the parameter → FIXED   (deploy/profiles/fixed.yaml)
3. replay the SAME attack          (solver, corpus, seed, budget unchanged)

verdict = fixed_verified      attack worked before, is blocked after  → the fix is proven
          not_fixed           attack still works after               → parameter change is insufficient
          attack_never_worked attack failed even before             → no evidence of the fault
Everything is kept: runs/cycles/<track>-<ts>/cycle.json + both run manifests. `attack_unchanged` is MEASURED
from those two manifests (null when they record too little to tell), never asserted.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.common.paths import next_run_name
from lab.run_track import _repo_root, write_aggregate_manifest

# One profile per track: each switches exactly ONE control off (Proposal 7.8 / 7.10).
PROFILE_TRACK = {"D": "D_missing_validation", "E": "E_nonce_bias", "F": "F_vulnerable_build", "G": "G_weak_policy"}
ROOT = REPO_ROOT  # the one definition of "repo root" — never count parents[] here
VERDICT_VI = {
    "fixed_verified": "Tấn công thành công ở bản lỗi và bị chặn ở bản vá",
    "not_fixed": "Tấn công VẪN thành công sau khi đổi parameter — chưa đủ",
    "attack_never_worked": "Tấn công không thành công ngay ở bản lỗi — chưa có bằng chứng",
    "inconclusive": "Một phía không hoàn tất hoặc cho kết quả inconclusive — không thể kết luận",
}


def run_cycle(track: str, runs_root: Path, truth_root: Path) -> dict:
    from lab.run_track import run_track

    fault_profile = PROFILE_TRACK[track]
    before = run_track(track, fault_profile, runs_root, truth_root)
    after = run_track(track, "fixed", runs_root, truth_root)
    sides = (before, after)
    # The cycle's whole claim is "the SAME attack, one parameter changed", so the two sides must have run
    # with the same seed / seed policy / budget. The cycle manifest records what the sides recorded — never
    # a default of its own — and a disagreement is loud instead of a silently wrong verdict.
    seed, seed_policy, budget_seconds = _attack_identity(before, after)
    unchanged = _attack_unchanged(before, after)
    if any(side.get("status", "completed") != "completed" or side.get("outcome") == "inconclusive" for side in sides):
        verdict = "inconclusive"
    elif not before["attack_succeeded"]:
        verdict = "attack_never_worked"
    elif after["attack_succeeded"]:
        verdict = "not_fixed"
    else:
        verdict = "fixed_verified"
    runs_root.mkdir(parents=True, exist_ok=True)
    stamp = next_run_name(runs_root / "cycles", prefix=f"{track}-")  # no throwaway directory
    out_dir = runs_root / "cycles" / f"{track}-{stamp}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = {
        "track": track, "verdict": verdict, "verdict_vi": VERDICT_VI[verdict],
        "before": {**before, "profile": fault_profile},
        "after": {**after, "profile": "fixed"},
        "attack_unchanged": unchanged,
        "parameter_changed": f"deploy/profiles/{fault_profile}.yaml → deploy/profiles/fixed.yaml",
    }
    (out_dir / "cycle.json").write_text(json.dumps(out, indent=2) + "\n")
    mf = write_aggregate_manifest(out_dir, _repo_root(runs_root), track=track, profile="cycle",
                                  status="completed", outcome=verdict, sample_count=2,
                                  seed=seed, seed_policy=seed_policy, budget_seconds=budget_seconds,
                                  curve=_attacked("curve", before, after), build=_attacked("build", before, after))
    return {**out, "manifest": str(mf)}


def _attack_identity(before: dict, after: dict) -> tuple[int | None, str, float | None]:
    """`(seed, seed_policy, budget_seconds)` of the two sides, read from THEIR manifests.

    Raises `ValueError` when a side does not record the attack identity, and when the sides disagree: a cycle
    whose attack parameters differ cannot support a before/after verdict, so it must not be written as one.
    """
    def identity(side: dict) -> tuple:
        m = json.loads(Path(side["manifest"]).read_text())
        missing = [k for k in ("seed", "seed_policy", "budget_seconds") if k not in m]
        if missing:
            raise ValueError(f"cycle side {side['manifest']} does not record the attack identity: {', '.join(missing)}")
        return m["seed"], m["seed_policy"], m["budget_seconds"]

    b, a = identity(before), identity(after)
    if b != a:
        raise ValueError(f"cycle sides disagree on the attack identity (seed, seed_policy, budget): {b} vs {a}")
    return b


#: What makes two runs "the same attack": everything the side manifests recorded about HOW they attacked.
#: `build` is deliberately absent — that is the one parameter the cycle changes (see _attacked).
ATTACK_KEYS = ("track", "source_type", "curve", "seed", "seed_policy", "budget_seconds")


def _attack_unchanged(before: dict, after: dict) -> bool | None:
    """Whether both sides recorded the SAME attack — measured from their manifests, never asserted.

    `None` when a side recorded too little to tell (an unreadable manifest, or one without the attack fields):
    an unrecorded identity is unknown, and unknown must not be written as "unchanged".

    `run_cycle` never gets `None` from a missing or unreadable manifest — `_attack_identity` reads the same two
    files first and raises — and `write_manifest` always records `track`/`source_type`/`curve`, so a cycle's
    `attack_unchanged` is `True` or `False`. The `None` branches guard a direct caller
    (`lab/tests/test_ops_config.py` pins both).
    """
    recorded = []
    for side in (before, after):
        try:
            manifest = json.loads(Path(side["manifest"]).read_text())
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if any(key not in manifest for key in ATTACK_KEYS):
            return None
        recorded.append(tuple(manifest[key] for key in ATTACK_KEYS))
    return recorded[0] == recorded[1]


def _attacked(key: str, before: dict, after: dict) -> str:
    """curve/build of the cycle manifest = what the two runs actually attacked (taken from their manifests, never a
    generic placeholder). The target is the same on both sides because the attack is unchanged; when the label differs
    (Track F: probe target `vuln` vs `fixed`) both are kept: `<before> → <after>`."""
    b, a = before[key], after[key]
    return b if b == a else f"{b} → {a}"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="lab.cycle")
    ap.add_argument("--track", required=True, choices=list("DEFG"))
    ap.add_argument("--runs-root", type=Path, default=ROOT / "runs", help="where evidence goes (default: <repo>/runs)")
    ap.add_argument("--truth-root", type=Path, default=ROOT / "runtime" / "truth")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    print(json.dumps(run_cycle(args.track, args.runs_root, args.truth_root), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
