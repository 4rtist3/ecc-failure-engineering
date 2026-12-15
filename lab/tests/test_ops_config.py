import re
"""V03 — docker compose profiles (standard/vulnerable/fixed) + CI runs `make test`."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_profiles_yaml_has_three_profiles():
    doc = yaml.safe_load((ROOT / "deploy" / "compose" / "profiles.yml").read_text())
    profiles = set()
    for svc in doc.get("services", {}).values():
        for p in svc.get("profiles", []):
            profiles.add(p)
    assert {"standard", "vulnerable", "fixed"} <= profiles


def test_ci_runs_make_test():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert doc.get("jobs"), "CI has no jobs"
    all_runs = []
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            if "run" in step:
                all_runs.append(step["run"])
    blob = "\n".join(all_runs)
    assert "make test" in blob


def _compose(name):
    return yaml.safe_load((ROOT / "deploy" / "compose" / name).read_text())


def test_network_zones_7_8():
    """Proposal 7.8: edge/app/rpc/lab zones; a service lists its networks explicitly."""
    net = yaml.safe_load((ROOT / "deploy" / "compose" / "db.yml").read_text())["networks"]
    assert {"edge", "app", "rpc", "lab"} <= set(net)
    svcs = _compose("profiles.yml")["services"]
    for p in ("standard", "vulnerable", "fixed"):
        # relayer needs app: it claims jobs + holds the advisory lock in Postgres (db lives on `app` only)
        assert set(svcs[f"relayer-{p}"]["networks"]) == {"app", "rpc"}
        assert set(svcs[f"api-{p}"]["networks"]) == {"app", "rpc"}
        assert set(svcs[f"indexer-{p}"]["networks"]) == {"app", "rpc"}
        assert svcs[f"relayer-{p}"]["command"] == ["pnpm", "relayer"]
        assert svcs[f"relayer-{p}"]["depends_on"][f"api-{p}"]["condition"] == "service_healthy"


def test_every_db_client_shares_a_network_with_db():
    """Docker only resolves a service name between containers on a shared network: a backend service
    whose DATABASE_URL targets `db` must be attached to at least one of db's networks, otherwise the
    stack starts but the service cannot connect (regression guard: relayer used to be on `rpc` only)."""
    db_nets = set(_compose("db.yml")["services"]["db"]["networks"])
    svcs = _compose("profiles.yml")["services"]
    clients = [
        name
        for name, svc in svcs.items()
        if "@db:" in str(svc.get("environment", {}).get("DATABASE_URL", ""))
    ]
    assert len(clients) == 9, clients  # api/relayer/indexer x 3 profiles
    for name in clients:
        assert set(svcs[name]["networks"]) & db_nets, (name, svcs[name]["networks"], db_nets)


def test_only_edge_and_loopback_db_are_published():
    published = []
    for name in ("db.yml", "profiles.yml", "edge.yml"):
        for svc in _compose(name)["services"].values():
            for port in svc.get("ports", []):
                published.append((name, port))
    assert [(n, str(p)) for n, p in published] == [("db.yml", "127.0.0.1:55432:5432"), ("edge.yml", "8443:8443")]


def test_relayer_key_is_read_only_and_secrets_stay_out_of_git():
    svcs = _compose("profiles.yml")["services"]
    for p in ("standard", "vulnerable", "fixed"):
        rel = [v for v in svcs[f"relayer-{p}"]["volumes"] if v.endswith(":/secrets:ro")]
        assert len(rel) == 1 and f"runtime/secrets/{p}" in rel[0]
        api = [v for v in svcs[f"api-{p}"]["volumes"] if v.endswith(":/secrets")]
        assert len(api) == 1, "api owns the receiver key dir (rw)"
    ignored = (ROOT / ".gitignore").read_text().split("\n")
    assert "runtime/" in ignored and "deploy/certs/" in ignored


#: Views that only DISPLAY which profile a past run used (the evidence bundle). They may name the
#: profile; they still may not store, switch or send one (checked below like every other file).
# demo/demoScenario.ts: the presenter script points at the evidence view's profile FILTER ("lọc profile
# D_missing_validation"); it only names the label, holds no control and makes no request.
READ_ONLY_EVIDENCE = {"lab/trackInfo.ts", "lab/LabResults.tsx", "overview/Overview.tsx", "demo/demoScenario.ts"}


def test_dapp_has_no_fault_toggle():
    """7.4/7.10: the user DApp never exposes a profile/vulnerability switch. The profile name may
    only appear as read-only data: the /config type, the pool panel label, and the lab evidence views."""
    src = ROOT / "apps" / "dapp" / "src"
    files = [p for p in src.rglob("*") if p.suffix in {".ts", ".tsx"} and ".test." not in p.name]
    from lab.common.faults import PROFILES
    needles = [n.lower() for n in PROFILES if n not in ("standard", "fixed")] + ["vulnerable"]
    hits = {p for p in files if any(n in p.read_text().lower() for n in needles)}
    assert {p.relative_to(src).as_posix() for p in hits} <= {"lib/config.ts", "pool/PoolPanel.tsx"} | READ_ONLY_EVIDENCE
    assert {"lib/config.ts", "pool/PoolPanel.tsx"} <= {p.relative_to(src).as_posix() for p in hits}
    for p in hits:
        text = p.read_text()
        assert "SWAP_PROFILE" not in text and "localStorage" not in text and "sessionStorage" not in text
        assert not any(w in text for w in ("setProfile", "switchProfile", "enableFault"))
    for p in hits - {src / "lab/LabResults.tsx"}:
        assert "<select" not in p.read_text()  # a <select> of profiles would be the switch we forbid
    # The one <select> in the evidence view is a local FILTER over bundled rows (useState, never sent).
    lab = (src / "lab/LabResults.tsx").read_text()
    assert lab.count("<select") == 1 and 'aria-label="lọc theo profile"' in lab
    assert "fetch(" not in lab  # the bundle is read through fetchLabRuns (GET) and nothing else


def test_dapp_only_writes_by_submitting_an_order():
    """Every request the DApp makes is a GET except one: POST of the encrypted order envelope.
    So no view — however it is extended — can reach a profile/fault endpoint."""
    src = ROOT / "apps" / "dapp" / "src"
    files = [p for p in src.rglob("*") if p.suffix in {".ts", ".tsx"} and ".test." not in p.name]
    writers = {}
    for p in files:
        text = p.read_text()
        for m in re.finditer(r'fetch\((\w+|`[^`]*`|"[^"]*")(,\s*\{[^}]*?method:\s*"([A-Z]+)")?', text, re.S):
            url, method = m.group(1), m.group(3) or "GET"
            if method != "GET":
                writers.setdefault(p.relative_to(src).as_posix(), []).append((url, method))
    assert writers == {"lib/submit.ts": [("`${baseUrl}/orders`", "POST")]}
    for p in files:  # and nobody bypasses fetch()
        assert not any(w in p.read_text() for w in ("XMLHttpRequest", "navigator.sendBeacon", "axios"))


def _chain_scripts(tmp_path):
    """Copy scripts/chain into tmp_path so the scripts' `cd .../../..` lands there, not in the repo."""
    dst = tmp_path / "scripts" / "chain"
    dst.mkdir(parents=True)
    for f in (ROOT / "scripts" / "chain").glob("*.sh"):
        (dst / f.name).write_text(f.read_text())
    return tmp_path


def _stub(tmp_path, name, body):
    d = tmp_path / "stub"; d.mkdir(exist_ok=True)
    f = d / name; f.write_text(f"#!/bin/sh\n{body}\n"); f.chmod(0o755)
    return d


def test_up_sh_failed_start_leaves_no_pid_or_rpc(tmp_path):
    """anvil dies at once → up.sh must exit 1 and leave nothing that down.sh could later `kill`."""
    import os
    import subprocess

    root = _chain_scripts(tmp_path)
    bin_dir = _stub(tmp_path, "anvil", "exit 1")
    _stub(tmp_path, "cast", "exit 1")
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    r = subprocess.run(["bash", str(root / "scripts/chain/up.sh")], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert not (root / "runtime/anvil.pid").exists(), "a stale pid file can get an unrelated process killed"
    assert not (root / "runtime/anvil.rpc").exists(), "a stale RPC URL would be used by lab_rpc()"


def test_down_sh_kills_only_a_real_anvil(tmp_path):
    """A stale pid that now belongs to another process must be left alone; a process named anvil is stopped."""
    import os
    import shutil
    import subprocess
    import time

    root = _chain_scripts(tmp_path)
    (root / "runtime").mkdir()
    bystander = subprocess.Popen(["sleep", "60"])
    try:
        (root / "runtime/anvil.pid").write_text(str(bystander.pid))
        subprocess.run(["bash", str(root / "scripts/chain/down.sh")], capture_output=True, text=True, timeout=60, check=True)
        assert bystander.poll() is None, "down.sh killed a process that is not anvil"
        assert not (root / "runtime/anvil.pid").exists(), "the stale pid file itself must still be removed"

        fake_anvil = tmp_path / "anvil"
        shutil.copy(shutil.which("sleep"), fake_anvil)
        anvil = subprocess.Popen([str(fake_anvil), "60"])
        time.sleep(0.2)
        (root / "runtime/anvil.pid").write_text(str(anvil.pid))
        subprocess.run(["bash", str(root / "scripts/chain/down.sh")], capture_output=True, text=True, timeout=60, check=True)
        assert anvil.wait(timeout=10) is not None
    finally:
        for proc in (bystander,):
            proc.kill(); proc.wait()


def test_live_faults_follow_deployed_profile_only():
    """Live faults in the running system are controlled solely by deploy/profiles/<p>.yaml (SWAP_PROFILE),
    never by a request header, query parameter, or DApp toggle."""
    backend_src = ROOT / "services" / "backend" / "src"
    # 1. decryptEnvelopeLegacy is called only in orders/service.ts, gated by faults.receiver.validate_point.
    legacy_calls = [
        p.relative_to(backend_src).as_posix()
        for p in backend_src.rglob("*.ts")
        if "decryptEnvelopeLegacy(" in p.read_text()
    ]
    assert sorted(legacy_calls) == ["envelope/decrypt.ts", "orders/service.ts"]
    svc = (backend_src / "orders/service.ts").read_text()
    assert "deps.cfg.faults.receiver.validate_point" in svc
    assert re.search(r"validate_point\s*\?\s*await decryptEnvelope\(", svc)
    assert re.search(r":\s*await decryptEnvelopeLegacy\(", svc)

    # 2. recoverWithPolicy in orders/validate.ts takes cfg.faults.verifier (from deployed profile, not request).
    val = (backend_src / "orders/validate.ts").read_text()
    assert "recoverWithPolicy(orderHash, p.signature, cfg.faults.verifier)" in val

    # 3. DApp lab wallet reads its nonce policy strictly from GET /config and nowhere else.
    wagmi = (ROOT / "apps/dapp/src/wagmi.ts").read_text()
    assert "`${baseUrl}/config`" in wagmi and "signerPolicyOf" in wagmi
    assert not any(w in wagmi for w in ("localStorage.", "sessionStorage.", "location.search", "URLSearchParams"))

    # 4. Compose binds each api-<p> service to its matching SWAP_PROFILE and mounts deploy/profiles.
    svcs = _compose("profiles.yml")["services"]
    for p in ("standard", "vulnerable", "fixed"):
        env = svcs[f"api-{p}"].get("environment", {})
        if isinstance(env, list):
            assert f"SWAP_PROFILE={p}" in env
        else:
            assert env.get("SWAP_PROFILE") == p
