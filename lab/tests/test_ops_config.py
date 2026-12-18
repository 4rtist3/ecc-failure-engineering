"""V03 — single parameterized compose stack (5 trust zones) + CI runs `make test`."""

import re

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_stack_is_one_parameterized_service_set():
    """One set of services selected by SWAP_PROFILE + project name; no per-profile copies, no `vulnerable`."""
    stack = _compose("stack.yml")
    assert not (ROOT / "deploy" / "compose" / "profiles.yml").exists()
    for name, svc in stack["services"].items():
        assert "profiles" not in svc, f"{name}: compose profiles must not select the fault profile"
        assert not re.search(r"-(standard|fixed|vulnerable)$", name), name
    text = (ROOT / "deploy" / "compose" / "stack.yml").read_text()
    assert "vulnerable" not in text.replace("F_vulnerable_build", "")
    assert "SWAP_PROFILE" in text and "COMPOSE_PROJECT_NAME" in (ROOT / "Makefile").read_text()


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


def _all_services():
    """db.yml + stack.yml + edge.yml merged by service name (what `docker compose -f a -f b -f c` sees)."""
    out = {}
    for f in ("db.yml", "stack.yml", "edge.yml"):
        for name, svc in _compose(f)["services"].items():
            out.setdefault(name, {}).update(svc)
    return out


def _nets(svc):
    n = svc.get("networks", [])
    return set(n if isinstance(n, list) else n.keys())


def test_network_zones_7_8():
    """Proposal 7.8: five zones, listed explicitly per service; edge never touches `app`."""
    net = _compose("stack.yml")["networks"]
    assert set(net) == {"edge", "front", "app", "rpc", "lab"}
    svcs = _all_services()
    assert _nets(svcs["edge"]) == {"edge", "front"}
    assert _nets(svcs["api"]) == {"front", "app", "rpc"}
    # relayer needs app: it claims jobs + holds the advisory lock in Postgres (db lives on `app` only)
    assert _nets(svcs["relayer"]) == {"app", "rpc"}
    assert _nets(svcs["indexer"]) == {"app", "rpc"}
    assert _nets(svcs["db"]) == {"app"}
    assert svcs["relayer"]["command"] == ["pnpm", "relayer"]
    assert svcs["relayer"]["depends_on"]["api"]["condition"] == "service_healthy"


def test_edge_not_on_app_network():
    svcs = _all_services()
    assert _nets(svcs["edge"]) == {"edge", "front"}
    assert "app" not in _nets(svcs["edge"]) and "rpc" not in _nets(svcs["edge"])
    assert not (_nets(svcs["edge"]) & _nets(svcs["db"])), "edge must have no path to the database"


def test_networks_are_project_scoped():
    """A hardcoded `name: ecclab-app` would make two profiles share (and collide on) one network."""
    for f in ("db.yml", "stack.yml", "edge.yml"):
        for net, conf in (_compose(f).get("networks") or {}).items():
            assert "name" not in (conf or {}), f"{f}: network {net} has a hardcoded name"


def test_every_db_client_shares_a_network_with_db():
    """Docker only resolves a service name between containers on a shared network (regression guard:
    relayer used to be on `rpc` only)."""
    svcs = _all_services()
    db_nets = _nets(svcs["db"])
    clients = [n for n, s in svcs.items() if "@db:" in str(s.get("environment", {}).get("DATABASE_URL", ""))]
    assert sorted(clients) == ["api", "indexer", "relayer"], clients
    for name in clients:
        assert _nets(svcs[name]) & db_nets, name


def test_only_edge_publishes_ports():
    published = [(n, str(p)) for n, s in _all_services().items() for p in s.get("ports", [])]
    assert len(published) == 1 and published[0][0] == "edge" and published[0][1].endswith(":8443"), published


def test_db_not_published():
    assert "ports" not in _all_services()["db"]


def test_db_clients_use_least_privilege_roles():
    """L7: no service logs in as the bootstrap superuser; only `api` may run DDL, relayer/indexer are DML-only."""
    svcs = _all_services()
    roles = {}
    for name in ("api", "relayer", "indexer"):
        url = str(svcs[name]["environment"]["DATABASE_URL"])
        m = re.match(r"postgres://([^:@]+):", url)
        assert m, f"{name}: DATABASE_URL không parse được: {url}"
        roles[name] = m.group(1)
    assert roles == {"api": "ecclab_api", "relayer": "ecclab_relayer", "indexer": "ecclab_indexer"}, roles
    assert "postgres://ecclab:ecclab@" not in (ROOT / "deploy" / "compose" / "stack.yml").read_text()

    sql = (ROOT / "deploy" / "postgres" / "init-roles.sql").read_text()
    for role in roles.values():
        assert f"CREATE ROLE {role} LOGIN" in sql, role
    # DDL belongs to the api role alone; relayer/indexer never get CREATE on a schema.
    assert "GRANT CREATE ON SCHEMA %I TO ecclab_api" in sql
    assert not re.search(r"GRANT CREATE ON SCHEMA %I TO [^\n]*ecclab_(relayer|indexer)", sql)

    db = _compose("db.yml")["services"]["db"]
    assert any("init-roles.sql" in str(v) and "02-roles.sql" in str(v) for v in db["volumes"]), \
        "init-roles.sql phải chạy sau 01-profiles.sql trên volume mới"
    # the bootstrap role stays for the healthcheck + init scripts only
    assert db["environment"]["POSTGRES_USER"] == "ecclab"


def test_chain_and_lab_runner_services_exist():
    svcs = _all_services()
    assert {"edge", "api", "relayer", "indexer", "db", "chain", "deployer", "lab-runner", "dashboard"} <= set(svcs)
    assert "ports" not in svcs["chain"], "anvil is reachable only on the rpc network"
    assert _nets(svcs["chain"]) == {"rpc"}
    assert svcs["chain"]["image"].startswith("ecclab/foundry")
    assert svcs["lab-runner"]["image"].startswith("ecclab/lab") and "lab" in _nets(svcs["lab-runner"])
    assert svcs["dashboard"]["image"].startswith("ecclab/lab") and _nets(svcs["dashboard"]) == {"lab"}
    assert svcs["deployer"].get("restart") == "no"
    # dashboard is evidence-read-only: every bind mount of runs/ or the source is :ro
    runs = [v for v in svcs["dashboard"]["volumes"] if "runs" in v]
    assert runs and all(v.endswith(":ro") for v in runs)


def _mounts(svc, container_prefix):
    # the host part may hold `${SWAP_PROFILE:-standard}`, so take the container path from the right
    return [v for v in svc.get("volumes", []) if re.search(r":(/[^:]*)(?::ro)?$", v).group(1).startswith(container_prefix)]


def test_api_and_relayer_have_disjoint_secret_mounts():
    svcs = _all_services()
    api = _mounts(svcs["api"], "/secrets")
    rel = _mounts(svcs["relayer"], "/secrets")
    assert any("/receiver" in v and not v.endswith(":ro") for v in api), "api owns receiver/ (rw)"
    assert any("/jwt" in v for v in api)
    assert not any("relayer.key" in v for v in api), "api must not see the gas key"
    assert len(rel) == 1 and "relayer.key" in rel[0] and rel[0].endswith(":ro"), rel
    assert not any(v.rstrip("/").endswith(":/secrets") or v.endswith(":/secrets:ro") for v in api + rel), \
        "no service mounts the whole secrets dir"
    host = lambda vs: {re.sub(r":/[^:]*(:ro)?$", "", v) for v in vs}  # noqa: E731
    assert not host(api) & host(rel)
    assert not _mounts(svcs["indexer"], "/secrets"), "indexer holds no secret"
    for v in api + rel:
        assert "runtime/secrets/${SWAP_PROFILE" in v


def test_research_containers_cannot_reach_secrets_or_certs():
    """lab-runner/dashboard run attack/research code: no mount may be the repo root or hold secrets/certs."""
    svcs = _all_services()
    for name in ("lab-runner", "dashboard"):
        for v in svcs[name].get("volumes", []):
            src = re.sub(r":/[^:]*(:ro)?$", "", v)
            if src.startswith("deployments"):
                continue
            norm = __import__("os").path.normpath(src)
            assert norm not in (".", "..", "../..", "../../"), (name, v)
            assert "runtime" not in src and "secrets" not in src and "certs" not in src, (name, v)
            assert not re.fullmatch(r"(\.\./)+\.?\.?/?", src), (name, v)
    for name in ("api", "relayer"):
        assert "UIDGID" in svcs[name]["user"], "api/relayer run as the uid owning the 0700 secret dirs"


def test_secret_dirs_are_not_world_writable():
    sh = (ROOT / "scripts" / "ops" / "seed-secrets.sh").read_text()
    assert "777" not in sh and "chmod 700" in sh


def test_relayer_key_is_read_only_and_secrets_stay_out_of_git():
    ignored = (ROOT / ".gitignore").read_text().split("\n")
    assert "runtime/" in ignored and "deploy/certs/" in ignored
    sh = (ROOT / "scripts" / "ops" / "seed-secrets.sh").read_text()
    assert "receiver" in sh and "jwt" in sh and "relayer.key" in sh


def test_lab_runner_cannot_bypass_edge_or_rate_limit():
    """lab-runner reaches only chain (rpc) + research network (lab); it is never on `front`/`edge`."""
    svcs = _all_services()
    nets = _nets(svcs["lab-runner"])
    assert nets == {"lab", "rpc"}
    assert not (nets & {"front", "edge"})


def test_services_are_hardened_and_egress_claim_is_scoped():
    svcs = _all_services()
    for name, svc in svcs.items():
        assert "no-new-privileges:true" in (svc.get("security_opt") or []), name
        assert "ALL" in (svc.get("cap_drop") or []), name
        assert svc.get("read_only") is True, name
    assert svcs["deployer"]["user"] != "0:0"
    stack = (ROOT / "deploy" / "compose" / "stack.yml").read_text()
    assert "NOT a host" in stack or "routing property" in stack
    assert "lab-runner" not in _compose("edge.yml")["services"]


def test_nginx_edge_rate_limits_and_proxies_api():
    conf = (ROOT / "deploy" / "nginx" / "edge.conf").read_text()
    assert "limit_req_zone" in conf and "limit_req zone=" in conf
    assert "proxy_pass http://api:8080/" in conf
    csp = next(line for line in conf.splitlines() if "Content-Security-Policy" in line)
    script_src = csp.split("script-src", 1)[1].split(";", 1)[0]
    assert "'unsafe-inline'" not in script_src
    for directive in ("frame-ancestors 'none'", "base-uri 'self'", "object-src 'none'"):
        assert directive in csp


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

    # 4. One compose stack: api/relayer/indexer all take the profile from SWAP_PROFILE (set per project by the
    #    Makefile), never a hardcoded value, so `lab-up PROFILE=x` is the only switch.
    svcs = _all_services()
    for name in ("api", "relayer", "indexer"):
        env = svcs[name].get("environment", {})
        assert "SWAP_PROFILE" in env and "${SWAP_PROFILE" in str(env["SWAP_PROFILE"]), name


def test_lab_switch_target_runs_full_sequence():
    """P7.4/7.10: sequential switch — export old evidence -> down -> reset chain -> up -> healthcheck -> print control."""
    mk = (ROOT / "Makefile").read_text()
    assert re.search(r"^lab-switch:", mk, re.M) and "scripts/ops/lab-switch.sh" in mk
    sh = (ROOT / "scripts/ops/lab-switch.sh").read_text()
    steps = ["export-evidence", "lab-down", "chain-reset-clean", "lab-up", "healthcheck", "control tắt"]
    pos = [sh.find(f"# STEP {s}") for s in steps]
    assert all(p >= 0 for p in pos), dict(zip(steps, pos))
    assert pos == sorted(pos), "steps out of order"
    assert "profile=" in sh
    assert "--hot" not in sh and "parallel" not in sh.lower()  # sequential only, no side-by-side


def test_cycle_attacks_track_profile():
    """Guard (already satisfied by Task 1): cycle D attacks D_missing_validation, then fixed — never 'vulnerable'."""
    from lab.cycle import PROFILE_TRACK

    assert PROFILE_TRACK["D"] == "D_missing_validation"
    src = (ROOT / "lab/cycle.py").read_text()
    assert "run_track(track, fault_profile" in src and 'run_track(track, "fixed"' in src
    assert '"vulnerable"' not in src


def test_lab_up_records_running_profile_and_switch_never_silently_skips():
    mk = (ROOT / "Makefile").read_text()
    up = mk.split("\nlab-up:")[1].split("\nlab-down:")[0]
    assert "runtime/current-profile" in up.strip().splitlines()[-1]
    sh = (ROOT / "scripts/ops/lab-switch.sh").read_text()
    assert "com.docker.compose.project=ecclab-" in sh and "several stacks running" in sh  # detects when no state file
    assert "ecclab/lab" in sh and "backup.sh" not in sh.replace("# ", "")  # export runs in the lab image
    assert "pg_dump" in sh and "aborting switch" in sh
    assert not [l for l in sh.splitlines() if "pg_dump" in l and "|| true" in l]  # dump failure is loud
    assert mk.splitlines()[0].count("lab-switch") == 1


def test_lab_switch_stale_state_file_does_not_abort():
    """State file naming a stack that is no longer running must skip export/down, not abort on pg_dump."""
    sh = (ROOT / "scripts/ops/lab-switch.sh").read_text()
    guard = sh.find("stale $STATE")
    assert 0 < guard < sh.find("# STEP export-evidence")
    assert 'OLD=""' in sh[guard : guard + 200]
    assert "com.docker.compose.project=ecclab-$(echo \"$OLD\"" in sh[:guard]  # running-container check precedes it
