"""Operator entry point for `make run-track TRACK=D PROFILE=<profile>` (standard|fixed|D_missing_validation|E_nonce_bias|F_vulnerable_build|G_weak_policy).

Runs ONE attack against the target built with deploy/profiles/<profile>.yaml and writes a run
manifest next to its evidence (fault_params, attack_succeeded). `lab.cycle` runs both sides.
Track F needs a C compiler for the native probe; it fails loudly when the host cannot build it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from lab.common.environment import REPO_ROOT
from lab.common.manifest import image_digests
from lab.common.faults import PROFILES, load_profile
from lab.common.schemas import validate

ROOT = REPO_ROOT  # the one definition of "repo root" — never count parents[] here
TRACKS = ("D", "E", "F", "G")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _repo_root(runs_root: Path) -> Path:
    """Artifact paths are stored relative to the repo that owns `runs/` (the real one, or a tmp root in tests)."""
    for cand in runs_root.resolve().parents:
        if (cand / "pyproject.toml").exists():
            return cand
    return runs_root.resolve().parent


def _artifact(path: Path, root: Path) -> dict:
    rel = str(path.resolve().relative_to(root.resolve()))
    return {"artifact_id": f"{path.parent.parent.name}-{path.stem}"[:128],
            "relative_path": rel, "sha256": _sha(path), "size": path.stat().st_size,
            "media_type": "application/json" if path.suffix == ".json" else "application/octet-stream"}


def git_commit() -> str:
    """The commit this evidence belongs to: `$GIT_COMMIT`, else `git rev-parse HEAD`, else `"unknown"`.

    Never guessed. `$GIT_COMMIT` wins because the lab container mounts only the worktree (its `.git`
    points at a host path git cannot resolve there); `make` already exports it with the same fallback.
    The value is not sanitised: anything that is not a 40-hex id or `"unknown"` fails schema validation
    in `write_aggregate_manifest` instead of being silently rewritten.
    """
    env = os.environ.get("GIT_COMMIT", "").strip()
    if env:
        return env
    try:
        proc = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):  # no git binary, no repo, timeout
        return "unknown"
    commit = proc.stdout.strip()
    return commit if proc.returncode == 0 and commit else "unknown"


def write_aggregate_manifest(run_dir: Path, root: Path, *, track: str, profile: str, status: str,
                             outcome: str, sample_count: int, seed: int = 1, controls: dict | None = None,
                             fault_params: dict | None = None, attack_succeeded: bool | None = None,
                             curve: str, build: str, seed_policy: str = "solver_only",
                             budget_seconds: float = 60.0) -> Path:
    """`curve` / `build` (required) say WHAT was actually attacked (see run_track): no caller can leave a generic
    placeholder behind."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{track}-{ts}-{_sha(run_dir / 'comparison.json')[:6]}" if (run_dir / "comparison.json").exists() \
        else f"{track}-{ts}-{hashlib.sha256(str(run_dir).encode()).hexdigest()[:6]}"
    artifacts = [_artifact(p, root) for p in sorted(run_dir.glob("*.json"))]
    manifest = {
        "run_id": run_id, "track": track, "profile": profile, "source_type": "synthetic",
        "curve": curve, "build": build, "seed": seed, "sample_count": sample_count,
        "status": status, "outcome": outcome, "created_at": datetime.now(UTC).isoformat(),
        "artifacts": artifacts, "budget_seconds": budget_seconds, "seed_policy": seed_policy,
        # REQ-31: which commit this evidence belongs to (see git_commit() — never guessed)
        "git_commit": git_commit(),
        # 7.8: khi profile lỗi tắt một control, ghi controlId vào run manifest
        "controls": {"disabled": list(fault_params["disabled_controls"])} if fault_params else controls,
        # What the target was built with (7.8) and whether the (unchanged) attack got through.
        "fault_params": fault_params,
        "attack_succeeded": attack_succeeded,
    }
    if images := image_digests():  # additive: provenance of the images the run executed against
        manifest["images"] = images
    errors = validate("run-manifest", manifest)
    if errors:
        raise ValueError("run manifest violates schema: " + "; ".join(errors))
    out = run_dir / "manifest.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n")
    return out


def run_track(track: str, profile: str, runs_root: Path, truth_root: Path) -> dict:
    track = track.upper()
    if track not in TRACKS:
        raise SystemExit(f"track must be one of {TRACKS}")
    if profile not in PROFILES:
        raise SystemExit(f"profile must be one of {PROFILES}")
    runs_root.mkdir(parents=True, exist_ok=True)
    truth_root.mkdir(parents=True, exist_ok=True)
    # Proposal 7.10: one fault configuration per run. Every target reads deploy/profiles/<profile>.yaml;
    # the attack (solver, corpus, seed, budget) is identical for all profiles.
    par = load_profile(profile)
    controls = {}
    facts = {}  # what was ACTUALLY attacked (curve/build in the manifest), named per track — never a placeholder
    status = "completed"
    seed_policy = "solver_only"
    budget_seconds = 60.0
    if track == "D":
        from lab.common.invalid_curve import TARGET
        from lab.track_d.experiments.run_d import run_side
        res = run_side(profile, runs_root, truth_root, seed=1, budget=budget_seconds, max_queries=100_000)
        run_dir = Path(res["run_dir"])
        status = res.get("status", "completed")
        count = int(res["oracle_queries"])
        if status != "completed" or res["outcome"] == "inconclusive":
            label = "inconclusive"
            succeeded = None
        else:
            recovered = res["outcome"] == "recovered"
            label = ("bypassed" if par.receiver.validate_point else "recovered") if recovered \
                else ("blocked" if par.receiver.validate_point else "not_recovered")
            succeeded = recovered
        facts = {"curve": TARGET.name, "build": "lab/track_d/target.py (receiver ECDH, small-subgroup oracle)"}
    elif track == "E":
        from lab.track_e.experiments.run_e import run_profile
        res = run_profile(profile, list(range(1, 11)), runs_root)
        run_dir = Path(res["run_dir"])
        recovered = res["recovered"] > 0
        count = res["trials"]
        label = "recovered" if recovered else ("not_recovered" if par.signer.nonce != "deterministic" else "blocked")
        succeeded = recovered
        # The lab signer uses the public seed for both the private scalar and the nonces.
        seed_policy = "key_and_solver"
        facts = {"curve": f"lab curve {par.signer.curve} (lab/common/curves.py)", "build": "lab/track_e signer + HNP solver"}
    elif track == "F":
        from lab.track_f.analysis import analyze
        from lab.track_f.collector import probe_target
        from lab.track_f.experiments.collect_run import collect_dataset
        # Same probe target/budget for both profiles; only timing.build (vuln → vuln, fixed → ct) differs.
        # scale=1000 keeps the vulnerable separation (≈1000 dependent iterations, µs) far above the
        # 2-tick detection threshold, so the demo does not hinge on a ~100 ns margin.
        ds = collect_dataset(probe_target(par.timing.build), n_per_class=200, scale=1000, seed=1,
                             truth_dir=truth_root / "track-f")
        from lab.common.paths import new_run_dir

        # collect_dataset does not create the run dir itself: ALWAYS make a fresh one, otherwise the
        # fixed run would overwrite the vulnerable run's analysis.json and destroy the "before" evidence.
        run_dir = new_run_dir(runs_root / "track-f")
        analysis = analyze(ds["traces"])
        (run_dir / "analysis.json").write_text(json.dumps(analysis, indent=2) + "\n")
        (run_dir / "collection.json").write_text(json.dumps(ds["collection_manifest"], indent=2) + "\n")
        recovered = analysis["detected"]
        count = len(ds["traces"])
        label = "detected" if recovered else "not_detected"
        succeeded = bool(recovered)
        # Honest label: the cycle times the SYNTHETIC probe (no EC arithmetic). The real OpenSSL 3.0.15/3.0.16
        # pair (CVE-2024-13176) is measured separately by lab/track_f/openssl_adapter.py (detection level, null here).
        facts = {"curve": "none (synthetic timing target, no EC arithmetic)",
                 "build": f"lab/track_f/probe/probe.c timing.build={par.timing.build}"}
    else:
        from lab.track_g.experiments.run_g import run_policy
        res = run_policy(profile, runs_root)
        run_dir = Path(res["run_dir"])
        recovered = bool(res["accepted_invalid"])
        count = len(res["rows"])
        label = "accepted_invalid" if recovered else ("regressed" if res["regressions"] else ("enforced" if par.verifier.enforce_low_s else "clean"))
        succeeded = recovered or label == "regressed"
        facts = {"curve": "P-256 (JWT ES256) + secp256k1 (orders)",
                 "build": "lab/track_g verifier adapters (strict/lax, jwt_es256 strict/weak; policy from the profile)"}
    outcome = label
    mf = write_aggregate_manifest(run_dir, _repo_root(runs_root), track=track, profile=profile, status=status,
                                  outcome=outcome, sample_count=count, controls=controls or None,
                                  fault_params=par.to_dict(), attack_succeeded=succeeded, **facts,
                                  seed_policy=seed_policy, budget_seconds=budget_seconds)
    return {"track": track, "profile": profile, "status": status, "outcome": outcome,
            "attack_succeeded": succeeded, "manifest": str(mf),
            "curve": facts["curve"], "build": facts["build"]}


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="lab.run_track")
    ap.add_argument("--track", required=True, choices=list(TRACKS))
    ap.add_argument("--profile", default="standard", choices=list(PROFILES),
                    help="deploy/profiles/<profile>.yaml = the fault parameters of the target under test")
    ap.add_argument("--runs-root", type=Path, default=ROOT / "runs", help="where evidence goes (default: <repo>/runs)")
    ap.add_argument("--truth-root", type=Path, default=ROOT / "runtime" / "truth")
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    print(json.dumps(run_track(args.track, args.profile, args.runs_root, args.truth_root), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
