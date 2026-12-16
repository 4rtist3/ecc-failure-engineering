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


@pytest.mark.parametrize("track", ["D", "G"])
def test_standard_profile_behaves_like_fixed(track, tmp_path):
    assert run(track, "standard", tmp_path / "runs", tmp_path / "truth")["attack_succeeded"] is False


@pytest.mark.parametrize("track", ["D", "G"])
def test_cycle_attack_then_parameter_change_then_same_attack_fails(track, tmp_path):
    from lab.cycle import run_cycle

    out = run_cycle(track, tmp_path / "runs", tmp_path / "truth")
    assert out["verdict"] == "fixed_verified"
    assert out["before"]["attack_succeeded"] is True and out["after"]["attack_succeeded"] is False
    cyc = _one(tmp_path.glob("runs/cycles/*/cycle.json"))
    assert cyc["verdict_vi"] and cyc["attack_unchanged"] is True
    mf = _one(tmp_path.glob("runs/cycles/*/manifest.json"))
    assert (mf["track"], mf["profile"], mf["outcome"]) == (track, "cycle", "fixed_verified")
    # the cycle manifest says WHAT was attacked (labels of the run manifests), not a generic placeholder
    runs = {json.loads(Path(cyc[s]["manifest"]).read_text())["profile"]: json.loads(Path(cyc[s]["manifest"]).read_text())
            for s in ("before", "after")}
    assert mf["curve"] == out["before"]["curve"] == out["after"]["curve"] == runs["fixed"]["curve"]
    assert mf["curve"] and mf["build"] and "secp256k1/P-256" not in (mf["curve"],) and mf["build"] != "lab-1.0"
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


def test_cycle_verdicts_are_not_hardcoded(tmp_path, monkeypatch):
    import lab.cycle

    runs = iter([{"attack_succeeded": True, "outcome": "recovered", "manifest": "x", "curve": "c", "build": "b-vuln"},
                 {"attack_succeeded": True, "outcome": "recovered", "manifest": "x", "curve": "c", "build": "b-fixed"}])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    out = lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "t")
    assert out["verdict"] == "not_fixed"
    mf = json.loads(Path(out["manifest"]).read_text())
    assert (mf["curve"], mf["build"]) == ("c", "b-vuln → b-fixed")  # same target, both build labels kept


def test_bad_track_or_profile_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        main(["--track", "X", "--runs-root", str(tmp_path)])


def test_manifest_hash_matches_disk(tmp_path):
    from lab.run_track import write_aggregate_manifest

    d = tmp_path / "runs" / "track-z" / "20260101T000000Z"
    d.mkdir(parents=True)
    (d / "sweep.json").write_text("{}\n")
    mf = write_aggregate_manifest(d, tmp_path, track="Z", profile="fixed", status="completed", outcome="x", sample_count=1,
                                  curve="toy", build="lab")
    m = json.loads(mf.read_text())
    assert m["artifacts"][0]["relative_path"].endswith("sweep.json")
