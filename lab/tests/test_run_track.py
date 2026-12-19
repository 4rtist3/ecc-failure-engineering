"""7.11 operator contract + the Topic 14 loop.

`make run-track TRACK=.. PROFILE=..` builds the target from deploy/profiles/<profile>.yaml and
replays ONE attack; `make cycle TRACK=..` runs vulnerable then fixed and judges the fix.
Uses tmp dirs; the toy Track D oracle and the Track G matrix are fast and need no compiler."""

import json
from pathlib import Path

import pytest

from lab.run_track import main, run_track as run


def _no_fpylll() -> bool:
    try:
        import fpylll  # noqa: F401
    except ImportError:
        return True
    return False


def _no_compiler() -> bool:
    """Track F builds the native probe (lab/track_f/probe/probe.c); without a C compiler it fails loudly."""
    import shutil

    from lab.track_f.environment import compiler_command

    try:
        return shutil.which(compiler_command().split()[0]) is None
    except FileNotFoundError:
        return True


# 1.a.6: one loop, four tracks. E needs the real lattice solver (fpylll) and F the native probe, so both
# are SKIPPED — never silently passed — where the tool is missing.
TRACK_CASES = [
    "D",
    "G",
    pytest.param("E", marks=pytest.mark.skipif(_no_fpylll(), reason="needs fpylll (the real lattice solver)")),
    pytest.param("F", marks=pytest.mark.skipif(_no_compiler(), reason="needs a C compiler (native Track F probe)")),
]


def _one(pattern):
    files = sorted(pattern, key=lambda p: p.stat().st_mtime)
    assert files, f"no {pattern}"
    return json.loads(files[-1].read_text())


def test_track_d_fixed_side_blocks_the_same_attack(tmp_path):
    res = run("D", "fixed", tmp_path / "runs", tmp_path / "truth")
    assert (res["outcome"], res["attack_succeeded"]) == ("blocked", False)
    assert set(_one(tmp_path.glob("runs/track-d/*/comparison.json"))) == {"fixed"}, "must not carry the other side's evidence"
    mf = _one(tmp_path.glob("runs/track-d/*/manifest.json"))
    assert mf["profile"] == "fixed" and mf["controls"]["disabled"] == []
    assert mf["fault_params"]["receiver"]["validate_point"] is True and mf["attack_succeeded"] is False


def test_track_d_vulnerable_side_leaks_to_the_solver(tmp_path):
    res = run("D", "D_missing_validation", tmp_path / "runs", tmp_path / "truth")
    assert (res["outcome"], res["attack_succeeded"]) == ("recovered", True)
    mf = _one(tmp_path.glob("runs/track-d/*/manifest.json"))
    assert mf["controls"]["disabled"] == ["SEC-C01"]  # exactly one control per fault profile


def test_track_g_policy_comes_from_the_profile_file(tmp_path):
    v = run("G", "G_weak_policy", tmp_path / "runs", tmp_path / "truth")
    assert v["attack_succeeded"] is True and v["outcome"] == "accepted_invalid"
    f = run("G", "fixed", tmp_path / "runs", tmp_path / "truth")
    assert (f["outcome"], f["attack_succeeded"]) == ("enforced", False)
    fixed_mf = [json.loads(p.read_text()) for p in tmp_path.glob("runs/track-g/*/manifest.json")]
    assert sorted(m["profile"] for m in fixed_mf) == ["G_weak_policy", "fixed"]


@pytest.mark.parametrize("track", TRACK_CASES)
def test_standard_profile_behaves_like_fixed(track, tmp_path):
    assert run(track, "standard", tmp_path / "runs", tmp_path / "truth")["attack_succeeded"] is False


@pytest.mark.parametrize("track", TRACK_CASES)
def test_cycle_attack_then_parameter_change_then_same_attack_fails(track, tmp_path):
    from lab.cycle import run_cycle

    out = run_cycle(track, tmp_path / "runs", tmp_path / "truth")
    assert out["verdict"] == "fixed_verified"
    assert out["before"]["attack_succeeded"] is True and out["after"]["attack_succeeded"] is False
    cyc = _one(tmp_path.glob("runs/cycles/*/cycle.json"))
    assert cyc["verdict_vi"] and cyc["attack_unchanged"] is True
    mf = _one(tmp_path.glob("runs/cycles/*/manifest.json"))
    assert (mf["track"], mf["profile"], mf["outcome"]) == (track, "cycle", "fixed_verified")
    from lab.common.schemas import validate
    assert validate("run-manifest", mf) == []
    for side in ("before", "after"):
        side_mf = json.loads(Path(cyc[side]["manifest"]).read_text())
        assert validate("run-manifest", side_mf) == []
    # the cycle manifest says WHAT was attacked (labels of the run manifests), not a generic placeholder
    runs = {json.loads(Path(cyc[s]["manifest"]).read_text())["profile"]: json.loads(Path(cyc[s]["manifest"]).read_text())
            for s in ("before", "after")}
    assert mf["curve"] == out["before"]["curve"] == out["after"]["curve"] == runs["fixed"]["curve"]
    assert mf["curve"] and mf["build"] and "secp256k1/P-256" not in (mf["curve"],) and mf["build"] != "lab-1.0"
    if track == "F":
        # the probe build differs by design (vuln → fixed): the cycle manifest keeps BOTH labels
        assert mf["build"] == f"{out['before']['build']} → {out['after']['build']}"
        assert mf["build"] == f"{runs['F_vulnerable_build']['build']} → {runs['fixed']['build']}"
    else:
        assert mf["build"] == out["before"]["build"] == runs["fixed"]["build"]
    cycles = tmp_path / "runs" / "cycles"
    assert sorted(p.name.split("-")[0] for p in cycles.iterdir()) == [track], "only <track>-<stamp> dirs"
    assert all(any(p.iterdir()) for p in cycles.iterdir()), "a cycle must not leave empty directories behind"


def test_track_f_loop_plumbing_without_a_compiler(tmp_path, monkeypatch):
    """Track F path of the loop with the native probe stubbed out (this host has no C compiler):
    profile build → probe target, a fresh run dir per side, verdict taken from the analysis."""
    import lab.track_f.experiments.collect_run as collect_run

    seen = []

    def fake_collect(target, scale, trials, bits, binary=None):
        seen.append(target)
        leak = 1_000_000 if target == "vuln" else 0  # bit-dependent work only on the vulnerable build
        return [{"trace_id": i, "bit": int(b), "ns": 50_000 + (leak if b == "1" else 0)} for i, b in enumerate(bits)]

    monkeypatch.setattr(collect_run, "collect", fake_collect)
    v = run("F", "F_vulnerable_build", tmp_path / "runs", tmp_path / "truth")
    f = run("F", "fixed", tmp_path / "runs", tmp_path / "truth")
    assert seen == ["vuln", "ct"], "timing.build must be mapped to a probe target, not passed through"
    assert (v["outcome"], v["attack_succeeded"]) == ("detected", True)
    assert (f["outcome"], f["attack_succeeded"]) == ("not_detected", False)
    run_dirs = sorted((tmp_path / "runs" / "track-f").iterdir())
    assert len(run_dirs) == 2, "each side keeps its own evidence"
    assert _one(run_dirs[0].glob("analysis.json"))["detected"] is True
    assert _one(run_dirs[1].glob("analysis.json"))["detected"] is False


def test_track_e_verification_uses_the_candidate_not_the_metadata(tmp_path, monkeypatch):
    """No fpylll needed. `recover_msb` returns (candidate, meta); the loop must check the CANDIDATE
    against Q. It used to read the pair the wrong way round, swallow the TypeError and report every
    run as 'not verified' — so the vulnerable side looked safe (verdict attack_never_worked)."""
    import lab.track_e.experiments.run_e as run_e
    from lab.common.curves import load_d1
    from lab.common.ec import mul

    c = load_d1()["toy32"]
    d = 123456789
    Q = mul(c, d, c.G)

    def fake_recover(_c, _Q, _sigs, zero_msb_bits):
        assert zero_msb_bits == run_e.ATTACK_ZERO_MSB_BITS
        return (d if fake_recover.give else None), {"lattice_dim": 8, "bound_bits": 24}
    fake_recover.give = True

    monkeypatch.setattr(run_e, "recover_msb", fake_recover)
    monkeypatch.setattr(run_e, "biased_signatures", lambda _c, n, bits, seed: (d, Q, [("h", "r", "s")] * n))

    out = run_e.run_profile("E_nonce_bias", [1, 2], None)
    assert out["recovered"] == 2 and out["trials"] == 2, "a correct candidate must be verified"
    assert out["success_rate"] == 1.0

    fake_recover.give = False
    out = run_e.run_profile("fixed", [1, 2], None)
    assert (out["recovered"], out["rows"][0]["solver_claimed"]) == (0, False)

    # a candidate that is not the key: claimed, not verified, and counted as a rejected claim
    monkeypatch.setattr(run_e, "recover_msb", lambda *_a, **_k: (d + 1, {"lattice_dim": 8}))
    out = run_e.run_profile("E_nonce_bias", [1], None)
    assert out["rows"][0] == {"seed": 1, "solver_claimed": True, "verified": False}
    assert out["claims_rejected"] == 1


@pytest.mark.skipif(_no_fpylll(), reason="needs fpylll (the real lattice solver)")
def test_track_e_real_loop_vulnerable_side_is_recovered_then_fixed_blocks(tmp_path):
    v = run("E", "E_nonce_bias", tmp_path / "runs", tmp_path / "truth")
    assert (v["outcome"], v["attack_succeeded"]) == ("recovered", True)
    f = run("E", "fixed", tmp_path / "runs", tmp_path / "truth")
    assert (f["outcome"], f["attack_succeeded"]) == ("blocked", False)
    dirs = sorted((tmp_path / "runs" / "track-e").iterdir())
    assert len(dirs) == 2, "each side keeps its own evidence"
    import json
    before = json.loads((dirs[0] / "sweep.json").read_text())
    assert before["recovered"] == before["trials"] > 0 and before["claims_rejected"] == 0


def _fake_side(root: Path, name: str, **identity) -> str:
    """Path of a real side manifest — the cycle reads seed/seed_policy/budget_seconds from it."""
    d = root / name
    d.mkdir(parents=True, exist_ok=True)
    mf = d / "manifest.json"
    mf.write_text(json.dumps({"seed": 1, "seed_policy": "solver_only", "budget_seconds": 60.0, **identity}))
    return str(mf)


def test_cycle_verdicts_are_not_hardcoded(tmp_path, monkeypatch):
    import lab.cycle

    runs = iter([{"attack_succeeded": True, "outcome": "recovered", "manifest": _fake_side(tmp_path, "before"),
                  "curve": "c", "build": "b-vuln"},
                 {"attack_succeeded": True, "outcome": "recovered", "manifest": _fake_side(tmp_path, "after"),
                  "curve": "c", "build": "b-fixed"}])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    out = lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "t")
    assert out["verdict"] == "not_fixed"
    mf = json.loads(Path(out["manifest"]).read_text())
    assert (mf["curve"], mf["build"]) == ("c", "b-vuln → b-fixed")  # same target, both build labels kept


def test_cycle_is_inconclusive_when_a_side_did_not_complete(tmp_path, monkeypatch):
    import lab.cycle
    from lab.common.schemas import validate

    runs = iter([{"status": "completed", "attack_succeeded": True, "outcome": "recovered",
                  "manifest": _fake_side(tmp_path, "before"), "curve": "c", "build": "b"},
                 {"status": "timed_out", "attack_succeeded": None, "outcome": "inconclusive",
                  "manifest": _fake_side(tmp_path, "after"), "curve": "c", "build": "b"}])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    out = lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "t")
    assert out["verdict"] == "inconclusive"
    mf = json.loads(Path(out["manifest"]).read_text())
    assert mf["outcome"] == "inconclusive" and validate("run-manifest", mf) == []


def test_e_fixed_profile_uses_rfc6979_not_biased_signer(tmp_path, monkeypatch):
    import lab.track_e.experiments.fixed.run_fixed as run_fixed
    import lab.track_e.experiments.run_e as run_e
    from lab.common.curves import load_d1
    from lab.common.ec import mul

    c = load_d1()["toy32"]
    d = 123456789
    Q = mul(c, d, c.G)
    seen = []

    def fake_deterministic(_c, count, seed):
        seen.append((count, seed))
        return d, Q, [("h", "r", "s")] * count

    monkeypatch.setattr(run_fixed, "deterministic_signatures", fake_deterministic)
    monkeypatch.setattr(run_e, "biased_signatures", lambda *a, **k: (_ for _ in ()).throw(AssertionError("fixed must not use biased signer")))
    monkeypatch.setattr(run_e, "recover_msb", lambda *_a, **_k: (None, {"lattice_dim": 8}))
    out = run_e.run_profile("fixed", [1], None)
    assert seen == [(6, 1)]
    assert out["signer"]["implementation"] == "rfc6979"
    assert out["recovered"] == 0


def test_run_track_manifest_records_seed_policy_and_validates(tmp_path, monkeypatch):
    from lab.common.schemas import validate

    v = run("G", "G_weak_policy", tmp_path / "runs", tmp_path / "truth")
    mf = json.loads(Path(v["manifest"]).read_text())
    assert mf["seed_policy"] == "solver_only" and validate("run-manifest", mf) == []
    # Track E derives both key and nonces from the public seed; its manifest must say so.
    import lab.track_e.experiments.run_e as run_e

    def fake_run_profile(profile, seeds, runs_root):
        d = runs_root / "track-e" / "fake"
        d.mkdir(parents=True)
        (d / "sweep.json").write_text("{}\n")
        return {"profile": profile, "recovered": 0, "trials": len(seeds), "run_dir": str(d),
                "rows": [{"seed": s, "solver_claimed": False, "verified": False} for s in seeds]}

    monkeypatch.setattr(run_e, "run_profile", fake_run_profile)
    e = run("E", "fixed", tmp_path / "runs2", tmp_path / "truth2")
    emf = json.loads(Path(e["manifest"]).read_text())
    assert emf["seed_policy"] == "key_and_solver" and validate("run-manifest", emf) == []


def test_bad_track_or_profile_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        main(["--track", "X", "--runs-root", str(tmp_path)])


def test_manifest_hash_matches_disk(tmp_path):
    from lab.run_track import write_aggregate_manifest

    d = tmp_path / "runs" / "track-z" / "20260101T000000Z"
    d.mkdir(parents=True)
    (d / "sweep.json").write_text("{}\n")
    mf = write_aggregate_manifest(d, tmp_path, track="Z", profile="fixed", status="completed", outcome="not_recovered",
                                  sample_count=1, seed=1, seed_policy="solver_only", budget_seconds=60.0,
                                  curve="toy", build="lab")
    m = json.loads(mf.read_text())
    assert m["artifacts"][0]["relative_path"].endswith("sweep.json")


def test_manifest_records_git_commit(tmp_path, monkeypatch):
    """REQ-31: the evidence names the commit it belongs to — $GIT_COMMIT, else `git rev-parse HEAD`,
    else "unknown". Never a made-up id, and a value that is not a commit fails schema validation."""
    from lab.common.schemas import validate
    from lab.run_track import write_aggregate_manifest

    d = tmp_path / "runs" / "track-z" / "20260101T000000Z"
    d.mkdir(parents=True)
    (d / "sweep.json").write_text("{}\n")

    def write() -> dict:
        return json.loads(write_aggregate_manifest(d, tmp_path, track="Z", profile="fixed", status="completed",
                                                   outcome="not_recovered", sample_count=1, seed=1,
                                                   seed_policy="solver_only", budget_seconds=60.0,
                                                   curve="toy", build="lab").read_text())

    monkeypatch.setenv("GIT_COMMIT", "0" * 40)
    m = write()
    assert m["git_commit"] == "0" * 40 and validate("run-manifest", m) == []

    class _NoGit:  # git missing / not a repository (the lab container mounts only the worktree)
        returncode = 128
        stdout = ""

    monkeypatch.delenv("GIT_COMMIT")
    monkeypatch.setattr("lab.common.environment.subprocess.run", lambda *a, **k: _NoGit())
    m = write()
    assert m["git_commit"] == "unknown" and validate("run-manifest", m) == []

    monkeypatch.setenv("GIT_COMMIT", "not-a-commit")  # a truncated/garbage id is rejected, not sanitised
    with pytest.raises(ValueError, match="run manifest violates schema"):
        write()


def test_manifest_records_the_attack_identity_each_track_really_ran(tmp_path):
    """D enforces an oracle budget; E/F/G do not (fixed grid / corpus) and G draws no seed at all.

    The manifest must say so — a nominal 60 s budget or a made-up seed would describe a run that
    never happened (independent review H4)."""
    d = json.loads(Path(run("D", "D_missing_validation", tmp_path / "runs", tmp_path / "truth")["manifest"]).read_text())
    assert (d["seed"], d["seed_policy"], d["budget_seconds"]) == (1, "solver_only", 60.0)
    g = json.loads(Path(run("G", "G_weak_policy", tmp_path / "runs", tmp_path / "truth")["manifest"]).read_text())
    assert (g["seed"], g["seed_policy"], g["budget_seconds"]) == (None, "solver_only", None)


def test_cycle_refuses_sides_that_disagree_on_the_attack_identity(tmp_path, monkeypatch):
    """A cycle claims the SAME attack on both sides: when seed / seed policy / budget differ, no verdict
    may be written at all."""
    import lab.cycle

    runs = iter([{"attack_succeeded": True, "outcome": "recovered", "manifest": _fake_side(tmp_path, "before"),
                  "curve": "c", "build": "b"},
                 {"attack_succeeded": False, "outcome": "blocked",
                  "manifest": _fake_side(tmp_path, "after", budget_seconds=30.0), "curve": "c", "build": "b"}])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    with pytest.raises(ValueError, match="attack identity"):
        lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "t")
    assert not (tmp_path / "runs" / "cycles").exists(), "a refused cycle must not leave a verdict directory"


def test_cycle_refuses_a_side_that_does_not_record_the_attack_identity(tmp_path, monkeypatch):
    """A side manifest without seed / seed policy / budget cannot support a before/after verdict, and the
    refusal is the documented `ValueError` — not a `KeyError` from inside the reader."""
    import lab.cycle

    thin = _fake_side(tmp_path, "before")
    manifest = json.loads(Path(thin).read_text())
    del manifest["budget_seconds"]
    Path(thin).write_text(json.dumps(manifest))
    runs = iter([{"attack_succeeded": True, "outcome": "recovered", "manifest": thin, "curve": "c", "build": "b"},
                 {"attack_succeeded": False, "outcome": "blocked", "manifest": _fake_side(tmp_path, "after"),
                  "curve": "c", "build": "b"}])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    with pytest.raises(ValueError, match="budget_seconds"):
        lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "t")
    assert not (tmp_path / "runs" / "cycles").exists(), "a refused cycle must not leave a verdict directory"
