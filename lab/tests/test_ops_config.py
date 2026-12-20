"""V03 — single parameterized compose stack (5 trust zones) + the CI narrow-mount contract.

CI does NOT call `make test` (that bind-mounts the whole repo, secrets included): the `containers` job
re-implements each suite with an explicit read-only mount list. These tests hold that contract: the list
covers every repo path the suites actually read, and it never exposes a secret directory.
"""

import ast
import importlib
import re

from pathlib import Path
from typing import NamedTuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]

#: Repo paths the containerised suites really do read (or, for the decoy below, write), yet CI deliberately does NOT
#: mount them: the container gets an empty writable scratch dir instead. EXACT paths, each with the reader that
#: justifies it — a blanket "never mounted" set used to exempt every path under runtime/ and runs/, so a NEW reader
#: there passed silently.
_MOUNT_EXEMPT = {
    "runs": "lab/tests/test_portfolio.py::scan_runs (returns [] when runs/ is missing)",
    "runs/zz-runsonly-2026-12-19.txt": "lab/tests/test_no_dangling_refs.py::test_no_dangling_doc_references "
                                        "(plants a decoy under the gitignored runs/ and deletes it; CI never mounts runs/)",
    "runtime/anvil.rpc": "tests/integration/lab-signer-swap/conftest.py (self-skips without a live chain)",
}


def _ci_run_blobs() -> list[str]:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert doc.get("jobs"), "CI has no jobs"
    return [step["run"] for job in doc["jobs"].values() for step in job.get("steps", []) if "run" in step]


def _pytest_step() -> str:
    """The `run:` body of the step that runs pytest inside the container with an explicit mount list."""
    for run in _ci_run_blobs():
        if "pytest" in run and "--mount" in run:
            return run
    raise AssertionError("no CI step runs pytest with an explicit bind-mount list")


def _mount_allowlist(run: str) -> set[str]:
    """Repo paths the step bind-mounts: the `for e in …`/`for f in …` lists plus any literal `--mount` source."""
    out: set[str] = set()
    for m in re.finditer(r"for ([a-z]) in ([^;]+?); do", run):
        if f"dst=/w/${m.group(1)}" not in run[m.end():m.end() + 400]:
            # Silently skipping a loop that is not building the mount list would drop mounts from `out` — and
            # with them every check that depends on it — without a word. The pytest step has no other loop, so
            # refuse to guess: a loop nobody can account for must be looked at, not skipped.
            raise AssertionError(
                f"vòng lặp `for {m.group(1)} in …` không dựng mount (không thấy dst=/w/${m.group(1)}): {m.group(0)!r}")
        out |= set(m.group(2).replace("\\\n", " ").split())
    out |= set(re.findall(r'--mount\s+"?type=bind,src=\$PWD/([^,"]+)', run))
    return {p for p in out if "$" not in p}  # `src=$PWD/$e` inside a loop body is not a path of its own


def test_ci_mount_list_covers_every_path_the_tests_read():
    """Every repo path a suite reads must be in the CI mount list, or the job dies on a clean runner.

    Recovered statically from the `ROOT / "a" / "b"` chains in lab/tests + tests/integration, so a NEW test
    that reads a path nobody mounted fails here instead of failing only on GitHub. Only the exact paths in
    `_MOUNT_EXEMPT` may stay unmounted.
    """
    allow = _mount_allowlist(_pytest_step())
    missing = sorted(p for p in _repo_paths_read_by_tests()
                     if p not in _MOUNT_EXEMPT and not _covered(p, allow))
    assert not missing, f"CI does not mount: {missing} (mount list: {sorted(allow)})"


def test_every_mount_exemption_is_still_read_by_a_suite():
    """An exemption no suite reads any more is dead weight that would silently hide a NEW reader."""
    read = _repo_paths_read_by_tests()
    stale = sorted(p for p in _MOUNT_EXEMPT if p not in read)
    assert not stale, f"exempted from the CI mount list, but nothing reads it any more: {stale}"


def test_the_resolver_sees_every_spelling_a_test_can_use():
    """A NEW test that reads an unmounted path through `os.path.join`, `Path(...)`, `.parent`, `.joinpath` or an
    f-string must be caught by this contract, not only by GitHub (14B-92)."""
    tree = ast.parse('''
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data" / "public-corpus"

a = os.path.join(ROOT, "deploy", "postgres", name)
b = Path(ROOT, "docs") / name
c = f"{ROOT}/evidence/{name}"
d = DATA.parent / "secret-corpus"
e = ROOT.joinpath("packages", name)
g = Path(ROOT / "lab" / "tests").parent
h = (ROOT / "deploy" / "compose").resolve()
''')
    file = ROOT / "lab" / "tests" / "test_ops_config.py"  # any real file two levels under the repo root
    got = _paths_in_tree(tree, _env_for(tree, file), file)
    assert {"deploy/postgres/~", "docs/~", "evidence/~", "data/secret-corpus", "packages/~",
            "lab", "deploy/compose"} <= got, sorted(got)
    assert "lab/tests" not in got, "chỉ biểu thức ngoài cùng mới là đường dẫn được đọc"


def _covered(path: str, allow: set[str]) -> bool:
    parts = path.split("/")
    return any("/".join(parts[:i]) in allow for i in range(1, len(parts) + 1))


def test_ci_narrow_mounts_never_expose_secrets():
    """M8c: the containerised suites must not see secrets, certificates, the venv or real run evidence."""
    allow = _mount_allowlist(_pytest_step())
    for bad in ("runtime", "runs", "deploy/certs", "node_modules", ".venv"):
        # PREFIX, not exact: mounting `runtime/secrets` or `deploy/certs/edge.key` exposes just as much as the
        # whole directory, and an exact match let every narrower secret mount through unnoticed.
        leaked = sorted(a for a in allow if a == bad or a.startswith(bad + "/"))
        assert not leaked, f"CI mounts {leaked} into the test container"
    assert not any(a.startswith(".env") for a in allow), sorted(allow)


def test_ci_runs_tests_integration_for_real():
    """M8a: a step must run tests/integration AND fail the job when the fixture skips instead of running."""
    blob = "\n".join(_ci_run_blobs())
    assert re.search(r"pytest[^\n]*tests/integration", blob), "no CI step runs tests/integration"
    assert "live lab chain unavailable" in blob, "the skip gate (grep on the skip reason) is gone"


_REPO = "<repo>"

#: Calls that BUILD a path out of their arguments (`Path(a, b)` / `os.path.join(a, b)`).
_PATH_CALLS = {"os.path.join", "posixpath.join", "Path", "pathlib.Path", "PurePath", "pathlib.PurePath"}
#: Calls that only re-spell a path that is already there.
_PASSTHROUGH_CALLS = {"str", "os.fspath"}


def _join(parts: list[str | None]) -> str | None:
    """`os.path.join` / `Path(a, b)` on statically known parts; an unknown part becomes `~` (dynamic tail)."""
    if not parts or parts[0] is None:
        return None
    out = parts[0]
    for part in parts[1:]:
        if part is None:
            out = f"{out}/~"
        elif part.startswith("/"):
            return None  # an absolute component resets the path: not a repo path this check can reason about
        else:
            out = f"{out}/{part}"
    return out


def _is_path_expr(node: ast.AST) -> bool:
    """Every spelling `_resolve` can evaluate — a `/` chain, a path call, `.parent`, `parents[N]`, an f-string."""
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, ast.Div)
    if isinstance(node, ast.Call):
        fn = ast.unparse(node.func)
        return (fn in _PATH_CALLS or fn in _PASSTHROUGH_CALLS
                or fn.endswith(".joinpath") or fn.endswith(".resolve"))
    if isinstance(node, ast.Attribute):
        return node.attr == "parent"
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Subscript):
        return (isinstance(node.value, ast.Attribute) and node.value.attr == "parents"
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int))
    return False


def _resolve(node, env: dict[str, str], file: Path) -> str | None:
    """Static evaluation of a path expression -> '<repo>', '<repo>/a/b', '<repo>/a/~' (dynamic tail) or None."""
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Subscript):
        value = node.value
        if (isinstance(value, ast.Attribute) and value.attr == "parents"
                and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int)):
            # only a `parents[N]` that really is the repo root counts; anything else is not a repo path
            return _REPO if file.parents[node.slice.value] == ROOT else None
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _resolve(node.left, env, file)
        if left is None:
            return None
        right = node.right
        if isinstance(right, ast.Constant) and isinstance(right.value, str):
            return f"{left}/{right.value}"
        return f"{left}/~"  # dynamic segment: the known prefix is still checkable
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base = _resolve(node.value, env, file)
        if base is None or base == _REPO:
            return None  # the repo root itself has no repo path above it
        head, _, _tail = base.rpartition("/")
        return head or None  # `a/b` -> `a`; a bare name has no parent inside the repo
    if isinstance(node, ast.Call):
        fn = ast.unparse(node.func)
        if fn in _PATH_CALLS:
            return _join([_resolve(a, env, file) for a in node.args])
        if isinstance(node.func, ast.Attribute) and fn.endswith(".joinpath"):
            return _join([_resolve(node.func.value, env, file), *(_resolve(a, env, file) for a in node.args)])
        if fn in _PASSTHROUGH_CALLS and len(node.args) == 1:
            return _resolve(node.args[0], env, file)
        if isinstance(node.func, ast.Attribute) and fn.endswith(".resolve"):
            return _resolve(node.func.value, env, file)  # resolve() only follows symlinks, it never moves the path
        return None
    if isinstance(node, ast.JoinedStr):
        out = ""
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                out += part.value
            elif isinstance(part, ast.FormattedValue):
                known = _resolve(part.value, env, file)
                out += known if known is not None else "~"
            else:
                return None
        return out or None
    return None


def _env_for(tree: ast.Module, file: Path) -> dict[str, str]:
    """Names bound to repo paths in `tree`: module-level `NAME = <path expr>` plus imported repo roots."""
    # `__file__` is this module's own path: `Path(__file__).parent.parent` then resolves like any other chain
    env: dict[str, str] = {"__file__": f"{_REPO}/{file.relative_to(ROOT).as_posix()}"}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            value = _resolve(stmt.value, env, file)
            if value is not None:
                env[stmt.targets[0].id] = value
    for node in ast.walk(tree):  # imported repo roots (lab.common.environment.REPO_ROOT)
        if isinstance(node, ast.ImportFrom) and node.module:
            try:
                module = importlib.import_module(node.module)
            except Exception:  # noqa: BLE001 - a module that cannot be imported has no repo root to check
                continue
            for alias in node.names:
                value = getattr(module, alias.name, None)
                if isinstance(value, Path) and value.resolve() == ROOT:
                    env[alias.asname or alias.name] = _REPO
    return env


def _paths_in_tree(tree: ast.Module, env: dict[str, str], file: Path) -> set[str]:
    """Repo-relative paths named by the OUTERMOST path expressions of `tree`."""
    out: set[str] = set()
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        if not _is_path_expr(node):
            continue
        value = _resolve(node, env, file)
        if not (value and value.startswith(_REPO + "/")):
            continue
        # only the OUTERMOST expression is a path that gets read: `ROOT / "deploy" / "compose" / name`
        # needs `deploy/compose`, not the intermediate `deploy` prefix — and `Path(ROOT / "a")` needs `a` once
        if any(_is_path_expr(anc) and _is_repo_path(_resolve(anc, env, file))
               for anc in _ancestors(node, parents)):
            continue
        parts = value[len(_REPO) + 1:].split("/")
        if parts[0] != "~":  # the first segment is dynamic -> nothing checkable
            out.add("/".join(parts))
    return out


def _repo_paths_read_by_tests() -> set[str]:
    """Repo-relative paths read by lab/tests + tests/integration, recovered from their path expressions.

    Every spelling a test can use to name a repo path counts — `ROOT / "a" / "b"`, `Path(ROOT, "a")`,
    `os.path.join(ROOT, "a", name)`, `p.parent`, `f"{ROOT}/a/{name}"` — not only the `/` chain, so a NEW test
    that reads an unmounted path fails here instead of failing only on GitHub.
    """
    files = sorted((ROOT / "lab" / "tests").rglob("*.py")) + sorted((ROOT / "tests" / "integration").rglob("*.py"))
    out: set[str] = set()
    for file in files:
        try:
            tree = ast.parse(file.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        out |= _paths_in_tree(tree, _env_for(tree, file), file)
    return out


def _is_repo_path(value: str | None) -> bool:
    return value == _REPO or (value is not None and value.startswith(_REPO + "/"))


def _ancestors(node: ast.AST, parents: dict[ast.AST, ast.AST]):
    while node in parents:
        node = parents[node]
        yield node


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


# ---- DApp requests, observed at the HTTP layer -----------------------------------------------------
# A `fetch(` regex cannot see the two auth calls: auth/useSession.ts wraps fetch in `post(f, url, body)` and passes
# the URL down, so the endpoint only exists where the wrapper is CALLED. These helpers walk the real call structure
# (strings, templates, comments and regex literals skipped, brackets balanced) so the guard below resolves every
# request to the path it actually targets — and fails loudly on a shape it cannot resolve instead of guessing.

_JS_KEYWORDS_BEFORE_REGEX = {"return", "typeof", "case", "of", "in", "delete", "void", "instanceof", "new", "yield", "await"}
_OPEN = {"(": ")", "[": "]", "{": "}"}
_ARROW = re.compile(r"\s*(?::[^=]*)?=>")
_INTERP = re.compile(r"\$\{[^}]*\}")
_METHOD_KEY = re.compile(r"\bmethod\s*:")
_METHOD = re.compile(r"\bmethod\s*:\s*([\"'`])([A-Za-z]+)\1")
_METHOD_TYPE = re.compile(r"\bmethod\s*:\s*(?:string|number|boolean|unknown|any|never|void|object)\b")


class _Call(NamedTuple):
    """One `(...)` in a TS/TSX file: who is called, the span of each argument, whether it declares a function."""

    callee: str
    args: list[tuple[int, int]]
    open: int
    close: int
    decl: bool


def _skip_string(text: str, i: int) -> int:
    q, j = text[i], i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
        elif text[j] == q:
            return j + 1
        else:
            j += 1
    raise ValueError(f"unterminated string at offset {i}")


def _skip_regex(text: str, i: int) -> int:
    j, in_class = i + 1, False
    while j < len(text):
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            j += 1
            while j < len(text) and text[j].isalpha():
                j += 1
            return j
        elif ch == "\n":
            raise ValueError(f"unterminated regex at offset {i}")
        j += 1
    raise ValueError(f"unterminated regex at offset {i}")


def _regex_allowed(text: str, i: int) -> bool:
    """A `/` opens a regex literal only where an expression may start — not `/>`, not `</`, not `a / b`."""
    if i + 1 < len(text) and text[i + 1] == ">":
        return False  # JSX self-closing tag
    if i > 0 and text[i - 1] == "<":
        return False  # JSX closing tag
    j = i - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return True
    ch = text[j]
    if ch in "(,=:[!&|?{};+-*%~^":
        return True
    if ch.isalnum() or ch in "_$":
        k = j
        while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
            k -= 1
        return text[k + 1:j + 1] in _JS_KEYWORDS_BEFORE_REGEX
    return False


def _skip_comment(text: str, i: int) -> int:
    if text[i + 1] == "/":
        j = text.find("\n", i)
        return len(text) if j == -1 else j + 1
    j = text.find("*/", i + 2)
    if j == -1:
        raise ValueError(f"unterminated block comment at offset {i}")
    return j + 2


def _skip_template(text: str, i: int) -> int:
    j = i + 1
    while j < len(text):
        ch = text[j]
        if ch == "\\":
            j += 2
        elif ch == "`":
            return j + 1
        elif ch == "$" and j + 1 < len(text) and text[j + 1] == "{":
            j = _skip_balanced(text, j + 1)
        else:
            j += 1
    raise ValueError(f"unterminated template at offset {i}")


def _skip_balanced(text: str, i: int) -> int:
    """Index just past the bracket at `i` — used for the `${...}` inside a template literal."""
    close, depth, j = _OPEN[text[i]], 0, i
    while j < len(text):
        ch = text[j]
        if ch == "/" and j + 1 < len(text) and text[j + 1] in "/*":
            j = _skip_comment(text, j)
            continue
        if ch in "\"'":
            j = _skip_string(text, j)
            continue
        if ch == "`":
            j = _skip_template(text, j)
            continue
        if ch == "/" and _regex_allowed(text, j):
            j = _skip_regex(text, j)
            continue
        if ch in _OPEN:
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                if ch != close:
                    raise ValueError(f"mismatched {ch!r} at offset {j}")
                return j + 1
        j += 1
    raise ValueError(f"unbalanced bracket at offset {i}")


def _ident_before(text: str, j: int) -> tuple[str, int]:
    end = j + 1
    while j >= 0 and (text[j].isalnum() or text[j] in "_$."):
        j -= 1
    return text[j + 1:end], j + 1


def _before_parens(text: str, i: int) -> int:
    """Index of the last significant char before the `(` at `i`, skipping a `<...>` type-argument list."""
    j = i - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    if j >= 0 and text[j] == ">":
        depth = 0
        while j >= 0:
            if text[j] == ">":
                depth += 1
            elif text[j] == "<":
                depth -= 1
                if depth == 0:
                    break
            j -= 1
        j -= 1
        while j >= 0 and text[j] in " \t\r\n":
            j -= 1
    return j


def _callee_before(text: str, i: int) -> tuple[str, bool] | None:
    """`(callee, is a `function` declaration)` for the `(` at `i`, or None when it is not a call at all."""
    j = _before_parens(text, i)
    if j < 0:
        return None
    name, start = _ident_before(text, j)
    if not name or not (name[-1].isalnum() or name[-1] in "_$"):
        return None
    k = start - 1
    while k >= 0 and text[k] in " \t\r\n":
        k -= 1
    prev, _ = _ident_before(text, k) if k >= 0 else ("", 0)
    return name.split(".")[-1], prev == "function"


def _decl_name_before(text: str, i: int) -> str | None:
    """`const post = (a, b) => …` / `const post = async (a, b) => …` -> post."""
    j = _before_parens(text, i)
    if j < 0:
        return None
    name, _ = _ident_before(text, j)
    if name == "async":
        j -= 1
        while j >= 0 and text[j] in " \t\r\n":
            j -= 1
        name, _ = _ident_before(text, j)
    if j < 0 or text[j] != "=":
        return None
    j -= 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    name, _ = _ident_before(text, j)
    return name or None


def _scan_calls(text: str) -> list[_Call]:
    """Every `(...)` in a TS/TSX file, with the span of each argument (outermost brackets balanced)."""
    calls: list[_Call] = []
    stack: list[dict] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] in "/*":
            i = _skip_comment(text, i)
        elif ch in "\"'":
            i = _skip_string(text, i)
        elif ch == "`":
            i = _skip_template(text, i)
        elif ch == "/" and _regex_allowed(text, i):
            i = _skip_regex(text, i)
        elif ch in _OPEN:
            stack.append({"ch": ch, "open": i, "arg_start": i + 1, "commas": [],
                          "callee": _callee_before(text, i) if ch == "(" else None})
            i += 1
        elif ch in ")]}":
            if not stack:
                raise ValueError(f"unbalanced {ch!r} at offset {i}")
            top = stack.pop()
            if top["ch"] == "(":
                starts = [top["arg_start"], *[c + 1 for c in top["commas"]]]
                args = [(a, b) for a, b in zip(starts, [*top["commas"], i]) if text[a:b].strip()]
                name = _decl_name_before(text, top["open"]) if _ARROW.match(text[i + 1:]) else None
                if name:
                    calls.append(_Call(name, args, top["open"], i, True))
                elif top["callee"]:
                    calls.append(_Call(top["callee"][0], args, top["open"], i, top["callee"][1]))
            i += 1
        elif ch == "," and stack:
            stack[-1]["commas"].append(i)
            i += 1
        else:
            i += 1
    if stack:
        raise ValueError(f"unclosed {stack[-1]['ch']!r} at offset {stack[-1]['open']}")
    return calls


def _api_path(arg: str) -> str | None:
    """The API path a URL argument spells, or None when it is not a string / template literal."""
    arg = arg.strip()
    if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in "\"'`":
        body = _INTERP.sub("", arg[1:-1])
        return body if body.startswith("/") else None
    return None


def _param_name(arg: str) -> str | None:
    m = re.match(r"\s*([A-Za-z_$][\w$]*)", arg)
    return m.group(1) if m else None


def _url_paths(url_arg: str, path: Path, call: _Call, parsed: dict) -> set[str]:
    """The API path(s) a request can target: the literal at the call site, or — when the call only forwards a
    parameter — the argument every call site of the declaring wrapper passes in that position."""
    literal = _api_path(url_arg)
    if literal is not None:
        return {literal}
    ident = _param_name(url_arg)
    assert ident, f"{path.name}: cannot read a URL out of {url_arg!r}"
    text, calls = parsed[path]
    decls = [c for c in calls if c.decl and c.open < call.open
             and ident in [_param_name(text[a:b]) for a, b in c.args]]
    assert decls, (f"{path.name}: {call.callee}({url_arg}, …) forwards a URL this guard cannot resolve — write the "
                   "endpoint literally at the call site, or teach the guard the wrapper")
    wrapper = max(decls, key=lambda c: c.open)
    slot = [_param_name(text[a:b]) for a, b in wrapper.args].index(ident)
    paths = set()
    for q, (qtext, qcalls) in parsed.items():
        for c in qcalls:
            if c.callee == wrapper.callee and not c.decl and len(c.args) > slot:
                arg = qtext[c.args[slot][0]:c.args[slot][1]].strip()
                resolved = _api_path(arg)
                assert resolved, f"{q.name}: {wrapper.callee}(…) passes {arg!r} where a URL path is expected"
                paths.add(resolved)
    assert paths, f"no call site of {wrapper.callee} passes a URL"
    return paths


def _dapp_requests(src: Path) -> list[tuple[str, str, str, set[str]]]:
    """Every HTTP request the DApp constructs -> (file, callee, method, the API paths it can target).

    A `method:` inside a call's arguments marks a request; its URL is the argument just before it. A `method:`
    that is neither a literal verb nor a type annotation, or that sits outside any call argument, is a request
    this guard cannot see — so it fails instead of passing silently.
    """
    parsed: dict[Path, tuple[str, list[_Call]]] = {}
    for p in sorted(src.rglob("*")):
        if p.suffix in {".ts", ".tsx"} and ".test." not in p.name:
            text = p.read_text()
            parsed[p] = (text, _scan_calls(text))
    out = []
    for p, (text, calls) in parsed.items():
        rel = p.relative_to(src).as_posix()
        for m in _METHOD_KEY.finditer(text):
            literal = _METHOD.match(text, m.start())
            if not literal:
                assert _METHOD_TYPE.match(text, m.start()), \
                    f"{rel}: `method:` is neither a literal verb nor a type annotation: {text[m.start():m.start() + 40]!r}"
                continue
            owner = next((c for c in calls if any(a <= m.start() < b for a, b in c.args)), None)
            assert owner is not None, f"{rel}: `method:` outside any call argument — this request is invisible to the guard"
            idx = next(i for i, (a, b) in enumerate(owner.args) if a <= m.start() < b)
            assert idx > 0, f"{rel}: request options without a URL argument"
            url_arg = text[owner.args[idx - 1][0]:owner.args[idx - 1][1]].strip()
            out.append((rel, owner.callee, literal.group(2), _url_paths(url_arg, p, owner, parsed)))
    return out


def test_dapp_only_writes_by_submitting_an_order():
    """Every request the DApp constructs is a GET except three POSTs — the two auth calls and the order envelope —
    resolved to the endpoints they really hit, so no view, however extended, can reach a profile/fault endpoint."""
    src = ROOT / "apps" / "dapp" / "src"
    sites = _dapp_requests(src)
    assert {method for _, _, method, _ in sites} <= {"GET", "POST"}, sites
    posts = sorted(path for _, _, method, paths in sites if method == "POST" for path in paths)
    assert posts == ["/auth/challenge", "/auth/token", "/orders"], posts
    assert {f for f, _, method, _ in sites if method == "POST"} == {"auth/useSession.ts", "lib/submit.ts"}
    for p in src.rglob("*"):  # and nobody bypasses fetch()
        if p.suffix in {".ts", ".tsx"} and ".test." not in p.name:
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


def _ops_sandbox(tmp_path, script: str) -> Path:
    """Copy scripts/ops/<script> into a throwaway root so its `cd ../..` lands in tmp_path, not in the repo."""
    dst = tmp_path / "scripts" / "ops"
    dst.mkdir(parents=True)
    (dst / script).write_text((ROOT / "scripts" / "ops" / script).read_text())
    return tmp_path


def test_lab_switch_export_tarball_is_not_inside_runs():
    """lab.ops.backup archives runs/ — a tarball written under runs/ is read back into its own archive."""
    sh = (ROOT / "scripts" / "ops" / "lab-switch.sh").read_text()
    out = re.search(r'^\s*OUT="([^"]+)"', sh, re.M)
    assert out, "lab-switch.sh no longer names its evidence tarball"
    assert out.group(1).startswith("runtime/backup/"), out.group(1)
    assert "runs/switch" not in sh
    # the directory is created and handed to the operator BEFORE the container writes into it
    assert sh.index("mkdir -p runtime/backup") < sh.index("own runtime/backup") < sh.index("python -m lab.ops.backup")


def test_backup_refuses_an_output_inside_an_archived_path(tmp_path):
    """The self-swallowing layout must be refused, not tarred: the output is a member of what it archives."""
    from lab.ops.backup import backup

    src = tmp_path / "src"
    (src / "runs" / "A-1").mkdir(parents=True)
    (src / "runs" / "A-1" / "manifest.json").write_text('{"run_id":"A-1"}')
    with pytest.raises(ValueError, match="inside the archived path"):
        backup([src / "runs"], src / "runs" / "switch" / "old.tar.gz", base=src)
    assert not (src / "runs" / "switch").exists(), "a refused backup must not create anything"
    out = backup([src / "runs"], src / "runtime" / "backup" / "old.tar.gz", base=src)
    assert out.exists()


def test_clean_rebuild_refuses_while_a_stack_is_running(tmp_path):
    """`rm -rf runtime` under a live stack deletes the secrets / compose env it is reading: refuse, and say which."""
    import os
    import subprocess

    root = _ops_sandbox(tmp_path, "clean-rebuild.sh")
    (root / "runtime" / "secrets").mkdir(parents=True)
    (root / "runtime" / "secrets" / "api.key").write_text("secret")
    docker = _stub(tmp_path, "docker", '[ "$1" = ps ] && printf \'%s\\n\' "$FAKE_STACKS"\nexit 0')
    env = {**os.environ, "PATH": f"{docker}{os.pathsep}{os.environ['PATH']}",
           "DOCKER": str(docker / "docker"), "FAKE_STACKS": "ecclab-standard"}
    r = subprocess.run(["bash", str(root / "scripts/ops/clean-rebuild.sh")], env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "refusing" in r.stderr and "ecclab-standard" in r.stderr, r.stderr
    assert (root / "runtime" / "secrets" / "api.key").read_text() == "secret", "runtime/ was deleted anyway"

    # nothing running -> the drill really runs (install + suite are stubbed; only tmp_path is touched)
    for name in ("pnpm", "uv", "make"):
        _stub(tmp_path, name, "exit 0")
    r = subprocess.run(["bash", str(root / "scripts/ops/clean-rebuild.sh")],
                       env={**env, "FAKE_STACKS": ""}, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "refusing" not in r.stderr
    assert not (root / "runtime").exists(), "with no stack up the drill must still remove runtime/"


def test_backup_probe_and_dump_hit_the_same_server(tmp_path):
    """The probe must look at the server the dump uses — one set of values — and name itself when it fails."""
    import os
    import subprocess

    root = _ops_sandbox(tmp_path, "backup.sh")
    bin_dir = _stub(tmp_path, "uv", "exit 0")
    _stub(tmp_path, "pg_isready", 'printf \'%s\\n\' "$*" >> "$RECORD"\nexit "${PG_ISREADY_RC:-0}"')
    _stub(tmp_path, "pg_dump", 'printf \'%s\\n\' "$*" >> "$RECORD"\necho "-- dump"')
    out = root / "evidence.tar.gz"
    record = tmp_path / "argv.log"
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "RECORD": str(record),
           "DB_PORT": "6000", "PG_ISREADY_RC": "1"}  # non-default port: a hardcoded 55432 probe must not pass
    r = subprocess.run(["bash", str(root / "scripts/ops/backup.sh"), str(out)], env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    assert record.read_text().splitlines() == ["-h 127.0.0.1 -p 6000 -U ecclab -d ecclab"], record.read_text()
    assert "probe failed: pg_isready -h 127.0.0.1 -p 6000 -U ecclab -d ecclab" in r.stderr, r.stderr
    assert not (root / "evidence.sql").exists(), "no dump may be written when the probe failed"

    record.write_text("")
    r = subprocess.run(["bash", str(root / "scripts/ops/backup.sh"), str(out)], env={**env, "PG_ISREADY_RC": "0"},
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    # pg_isready first, then pg_dump: same host, same port, same user, same database
    assert record.read_text().splitlines() == ["-h 127.0.0.1 -p 6000 -U ecclab -d ecclab",
                                              "-h 127.0.0.1 -p 6000 -U ecclab ecclab"]
    assert (root / "evidence.sql").read_text() == "-- dump\n"


def test_edge_port_reaches_the_recipe_environment():
    """EDGE_PORT is read by lab-switch.sh's RECIPE (`${EDGE_PORT:-8443}`), not by make: a value set in the
    Makefile must be exported, or the healthcheck probes 8443 while the stack listens elsewhere."""
    import shutil
    import subprocess

    mk = (ROOT / "Makefile").read_text()
    assert re.search(r"^export EDGE_PORT\b", mk, re.M), "Makefile must export EDGE_PORT into recipe environments"
    make = shutil.which("make")
    if not make or "GNU" not in subprocess.run([make, "--version"], capture_output=True, text=True).stdout:
        pytest.skip("needs GNU make")
    probe = 'EDGE_PORT = 9443\nprint-edge-port:\n\t@echo "EDGE_PORT=$$EDGE_PORT"'
    r = subprocess.run([make, "--no-print-directory", "-f", "Makefile", "--eval", probe, "print-edge-port"],
                       cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip().splitlines()[-1] == "EDGE_PORT=9443", f"recipe did not see EDGE_PORT: {r.stdout!r}"


def test_lab_runner_mounts_the_lab_tree_read_only():
    """Nothing in the lab tree is written at run time (evidence -> /w/runs, scratch -> the /w/runtime tmpfs),
    so the research container gets it read-only: a run cannot rewrite the code it is measured by."""
    svcs = _all_services()
    assert [v for v in svcs["lab-runner"]["volumes"] if "/w/lab" in v] == ["../../lab:/w/lab:ro"]
    assert [v for v in svcs["dashboard"]["volumes"] if "/w/lab" in v] == ["../../lab:/w/lab:ro"]


def test_cycle_attack_unchanged_is_measured_from_the_side_manifests(tmp_path, monkeypatch):
    """`attack_unchanged` must come from what the two sides recorded — never a hardcoded True."""
    import json

    import lab.cycle
    from lab.cycle import _attack_unchanged

    def side(name: str, **over) -> dict:
        d = tmp_path / name
        d.mkdir(parents=True, exist_ok=True)
        mf = d / "manifest.json"
        mf.write_text(json.dumps({"track": "D", "source_type": "synthetic", "curve": "c", "seed": 1,
                                  "seed_policy": "solver_only", "budget_seconds": 60.0, **over}))
        return {"attack_succeeded": True, "outcome": "recovered", "manifest": str(mf),
                "curve": over.get("curve", "c"), "build": "b"}

    same = side("before")
    assert _attack_unchanged(same, side("after")) is True
    assert _attack_unchanged(same, side("other-curve", curve="c2")) is False
    # a side that recorded too little to tell is unknown, not "unchanged"
    thin = side("thin")
    (tmp_path / "thin" / "manifest.json").write_text('{"seed": 1, "seed_policy": "solver_only", "budget_seconds": 60.0}')
    assert _attack_unchanged(same, thin) is None
    assert _attack_unchanged(same, {"manifest": str(tmp_path / "missing.json")}) is None

    # and the cycle writes what it measured: two sides that attacked different curves are NOT "unchanged"
    runs = iter([side("c-before"), side("c-after", curve="c2")])
    monkeypatch.setattr("lab.run_track.run_track", lambda *a, **k: next(runs))
    out = lab.cycle.run_cycle("D", tmp_path / "runs", tmp_path / "truth")
    assert out["attack_unchanged"] is False
    cyc = json.loads(next((tmp_path / "runs" / "cycles").glob("*/cycle.json")).read_text())
    assert cyc["attack_unchanged"] is False
    src = (ROOT / "lab" / "cycle.py").read_text()
    assert '"attack_unchanged": unchanged' in src and '"attack_unchanged": True' not in src


def test_d2_cycle_measurement_has_a_committed_entry_point():
    """The D2 `cpu_cycles` column only exists inside a `--user 0:0 --cap-add PERFMON` container.

    The requirement used to live in prose only, so the committed cycle numbers could not be reproduced from
    the repo. The invocation must be a committed target, and it must be the one the docs describe. Running as
    root leaves the TRACKED corpus file root-owned, so the recipe must also hand it back.
    """
    mk = (ROOT / "Makefile").read_text()
    assert re.search(r"^corpus-d2-perf:", mk, re.M), "Makefile must expose the D2 cycle measurement"
    block = mk.split("corpus-d2-perf:", 1)[1].split("\n\n", 1)[0]
    assert "--user 0:0" in block and "--cap-add PERFMON" in block
    assert "lab.corpus.d2_benchmark" in block
    assert "chown -R $(UIDGID) /w/data/public-corpus/D2 /w/runtime/d2" in block, "root-created artifacts must be handed back"


def test_image_pin_contract_is_in_the_makefile_and_the_pin_file_stays_generated():
    """`make verify-images` là hợp đồng pin ảnh, còn `runtime/image-pins.env` là tệp do `make lab-up` sinh ra.

    Tệp pin bị `.gitignore` nên không có trong một bản clone sạch: điều kiểm được từ repo là hợp đồng trong
    Makefile — target tồn tại và nằm trong `.PHONY`, đọc đúng tệp pin, so bằng digest nội dung (`.Image`) chứ
    không bằng tag, và `lab-up` tự gọi nó ngay sau khi ghi tệp pin. `docs/spec/checklist.md` (chiều Operational
    correctness) trích đúng những điều này.
    """
    mk = (ROOT / "Makefile").read_text()
    assert re.search(r"^verify-images:", mk, re.M), "Makefile must expose verify-images"
    assert "verify-images" in mk.splitlines()[0], "verify-images must be .PHONY"
    block = mk.split("verify-images:", 1)[1].split("\n\n", 1)[0]
    assert "runtime/image-pins.env" in block, "verify-images must read the pin file"
    assert "--format '{{.Image}}'" in block, "verify-images must compare the content digest, not the tag"
    assert mk.count("runtime/image-pins.env") >= 2, "the pin file must be both written (lab-up) and read"
    assert "$(MAKE) --no-print-directory verify-images" in mk, "lab-up must run verify-images itself"
    ignored = {line.strip() for line in (ROOT / ".gitignore").read_text().splitlines()}
    assert "runtime/" in ignored, "runtime/ must stay gitignored — the pin file is generated, never committed"


def test_verify_images_recipe_resolves_every_pin_key(tmp_path):
    """Chạy thật công thức `verify-images` trên một bản clone giả — cả tám service phải ra `OK`.

    Bản ghi pin (`scripts/ops/image-digests.sh`) và bản đọc pin (`verify-images`) là hai nơi khác nhau, nên một
    chỗ đổi tên key hay ghép thiếu dấu `_` chỉ lộ ra khi chạy: mọi service báo `no recorded digest` và `make
    lab-up` hỏng ngay sau khi vừa ghi pin. Test này ghép hai nửa ấy bằng stub `docker`/`compose` (id ảnh là
    chuỗi mờ, chỉ cần hai bên trùng nhau) rồi chạy đúng công thức đã commit trong Makefile.

    Ba trạng thái phải phân biệt được: pin khớp (`OK`, exit 0), pin lệch (`DRIFT`, exit 1) và pin vắng
    (`no recorded digest`, exit 1 — một bản clone sạch chưa chạy `lab-up` phải nói rõ điều đó, không được chết
    im với exit 2 vì `sed` không đọc được tệp vắng mặt dưới `set -e`).
    """
    import os
    import subprocess

    mk = (ROOT / "Makefile").read_text()
    m = re.search(r"^verify-images:\n((?:\t.*\n)+)", mk, re.M)
    assert m, "Makefile must expose a verify-images recipe"
    recipe = m.group(1)
    assert "sed 's/^export //'" in mk, "lab-up phải ghi pin bằng `sed 's/^export //'` — test này mô phỏng đúng bước đó"

    pairs = re.findall(r"([a-z][a-z0-9-]*):(DOCKER_IMAGE_(?:DIGEST|PIN))(?![A-Z_])", recipe)
    assert [svc for svc, _ in pairs] == ["api", "relayer", "indexer", "lab-runner",
                                        "edge", "chain", "deployer", "dashboard"], pairs
    upper = {svc: svc.upper().replace("-", "_") for svc, _ in pairs}

    script = (ROOT / "scripts" / "ops" / "image-digests.sh").read_text()
    writer: dict[str, str] = {}
    for chunk in re.findall(r"^for pair in (.+?); do", script, re.M):
        for svc, img in re.findall(r"([A-Z_]+):(ecclab/[a-z0-9-]+)", chunk):
            writer[svc] = img
    assert set(writer) == set(upper.values()), sorted(writer)

    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / "map").write_text("\n".join(f"{svc} {writer[upper[svc]]}" for svc, _ in pairs) + "\n")
    docker = stub / "docker"
    docker.write_text(r"""#!/bin/sh
# stub: the last argument is an image ref or a container id `cid-<service>`; the id is an opaque string.
last=""
for a in "$@"; do last="$a"; done
case "$last" in
  cid-*) img=$(awk -v s="${last#cid-}" '$1 == s { print $2 }' "$MAP") ;;
  *) img="$last" ;;
esac
[ -n "$img" ] || exit 1
echo "sha256:$img"
""")
    compose = stub / "compose"
    compose.write_text(r"""#!/bin/sh
# stub: `ps -aq <service>` prints one fake container id.
last=""
for a in "$@"; do last="$a"; done
echo "cid-$last"
""")
    for path in (docker, compose):
        path.chmod(0o755)

    env = {**os.environ, "MAP": str(stub / "map")}
    assert "DOCKER='$(DOCKER)' bash scripts/ops/image-digests.sh" in mk, \
        "lab-up phải truyền DOCKER cho image-digests.sh — thiếu thì script tự dò `docker`/`sudo docker` và pin rỗng"
    w = subprocess.run(["bash", str(ROOT / "scripts" / "ops" / "image-digests.sh")],
                       cwd=tmp_path, env={**env, "DOCKER": str(docker)},
                       capture_output=True, text=True, timeout=60)
    assert w.returncode == 0, w.stderr
    pins: dict[str, str] = {}
    for line in w.stdout.splitlines():
        assert line.startswith("export "), line
        key, _, value = line[len("export "):].partition("=")
        pins[key] = value
    # vòng khép: key bản ghi sinh ra phải đúng bằng key bản đọc tra cứu
    assert set(pins) == {f"{prefix}_{upper[svc]}" for svc, prefix in pairs}, sorted(pins)

    makefile = tmp_path / "pins.mk"
    makefile.write_text(f"COMPOSE := {compose}\nDOCKER := {docker}\nverify-images:\n{recipe}")
    pins_text = "\n".join(f"{k}={v}" for k, v in sorted(pins.items())) + "\n"
    pins_file = tmp_path / "runtime" / "image-pins.env"
    pins_file.parent.mkdir()

    def run(cwd: Path):
        return subprocess.run(["make", "-f", str(makefile), "verify-images"], cwd=cwd, env=env,
                              capture_output=True, text=True, timeout=60)

    pins_file.write_text(pins_text)
    ok = run(tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "image provenance OK" in ok.stdout
    assert "no recorded digest" not in ok.stdout and "DRIFT" not in ok.stdout
    for svc, _ in pairs:
        assert f"{svc}: OK sha256:{writer[upper[svc]]}" in ok.stdout, ok.stdout
    assert ok.stdout.count(": OK ") == len(pairs)

    edge_key = f"DOCKER_IMAGE_PIN_{upper['edge']}"
    pins_file.write_text(pins_text.replace(f"{edge_key}={pins[edge_key]}", f"{edge_key}=sha256:stale"))
    drift = run(tmp_path)
    # `make` luôn trả 2 khi công thức hỏng, nên trạng thái phải đọc ở đầu ra chứ không ở mã thoát của make.
    assert drift.returncode != 0, drift.stdout + drift.stderr
    assert f"edge: DRIFT recorded=sha256:stale running=sha256:{writer[upper['edge']]}" in drift.stdout
    assert "image provenance MISMATCH" in drift.stderr
    assert drift.stdout.count(": OK ") == len(pairs) - 1

    clean = tmp_path / "clean-clone"
    clean.mkdir()
    missing = run(clean)
    # Bản clone sạch chưa chạy `lab-up`: phải nói rõ từng service, KHÔNG được chết im (trước đây `sed` không
    # đọc được tệp vắng mặt dưới `set -e` làm công thức thoát 2 mà không in một dòng nào).
    assert missing.returncode != 0, (missing.returncode, missing.stdout, missing.stderr)
    assert missing.stdout.count("no recorded digest (run make lab-up)") == len(pairs), missing.stdout
    assert "image provenance MISMATCH" in missing.stderr


def test_image_digest_names_reach_the_run_manifest():
    """Tên biến digest phải đi trọn đường: `image-digests.sh` (ghi) → `stack.yml` (chuyển tiếp) → manifest (đọc).

    Cùng lớp lỗi với `verify-images`: hai nửa hợp đồng trôi lệch thì không có gì đỏ, chỉ có provenance trong
    run manifest rỗng đi. Nhóm `DOCKER_IMAGE_PIN_*` (chỉ để `verify-images` đối chiếu) phải KHÔNG được chuyển
    tiếp, để manifest giữ đúng bốn mục như trước.
    """
    from lab.common.manifest import image_digests

    script = (ROOT / "scripts" / "ops" / "image-digests.sh").read_text()
    keys: dict[str, str] = {}
    for chunk, body in re.findall(r"^for pair in (.+?); do\n(.*?)^done", script, re.M | re.S):
        prefix = re.search(r"printf 'export (DOCKER_IMAGE_(?:DIGEST|PIN))_%s", body)
        assert prefix, body
        for svc, _img in re.findall(r"([A-Z_]+):(ecclab/[a-z0-9-]+)", chunk):
            keys[f"{prefix.group(1)}_{svc}"] = svc
    digest = {k: v for k, v in keys.items() if k.startswith("DOCKER_IMAGE_DIGEST_")}
    pins = {k: v for k, v in keys.items() if k.startswith("DOCKER_IMAGE_PIN_")}
    assert sorted(digest) == ["DOCKER_IMAGE_DIGEST_API", "DOCKER_IMAGE_DIGEST_INDEXER",
                              "DOCKER_IMAGE_DIGEST_LAB_RUNNER", "DOCKER_IMAGE_DIGEST_RELAYER"], sorted(digest)
    assert len(pins) == 4, sorted(pins)

    forwarded = _compose("stack.yml")["services"]["lab-runner"]["environment"]
    for key in digest:
        assert forwarded.get(key) == f"${{{key}:-}}", (key, forwarded.get(key))
    for key in pins:
        assert key not in forwarded, f"{key} chỉ dùng cho verify-images, không được chuyển vào lab-runner"

    assert set(image_digests({k: "sha256:x" for k in digest})) == {"api", "relayer", "indexer", "lab-runner"}
    assert image_digests({k: "" for k in digest}) == {}
    assert image_digests({k: "sha256:x" for k in pins}) == {}


def test_makefile_exposes_7_11_contract():
    """P§7.11: sáu lệnh vận hành mà bản đề xuất nêu tên phải là target thật của Makefile, có công thức.

    `docs/spec/README.md` trích đúng tên test này làm bằng chứng cho hàng 7.11, nên trích dẫn ấy chỉ còn đúng
    khi test này tồn tại và chính nó kiểm danh sách target (một tên target biến mất hoặc chỉ còn là khai báo
    rỗng sẽ làm hàng 7.11 đỏ).
    """
    mk = (ROOT / "Makefile").read_text()
    required = ["lab-up", "seed-demo", "smoke", "run-track", "report", "reset-demo"]
    blocks: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in mk.splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*):(?!=)", line)
        if m:
            current = blocks.setdefault(m.group(1), [])
            continue
        if current is None:
            continue
        if line.startswith("\t"):
            current.append(line)
        elif line.strip() and not line.startswith("#"):
            current = None  # a new non-recipe line ends the block
    for name in required:
        assert name in blocks, f"Makefile thiếu target {name}"
        assert [line for line in blocks[name] if line.strip()], f"target {name} không có công thức (recipe)"
    phony = mk.splitlines()[0]
    assert all(name in phony for name in required), "cả sáu target phải nằm trong .PHONY"


def test_edge_tmpfs_is_writable_by_the_non_root_uid():
    """The edge runs non-root (14B-82) and must still be able to create nginx's temp dirs and its pid file.

    A bare `tmpfs:` entry inherits the mode of the directory it shadows — measured on 2026-12-20 with Docker
    29.1.3: `/var/cache/nginx` and `/run` are 0755 root-owned in nginx:1.27-alpine, so uid 1001 got EACCES on
    `mkdir("/var/cache/nginx/client_temp")`, the container crash-looped, and `compose up -d --wait` still returned
    0. The two mounts nginx writes into must name the operator uid and must not be world-writable — the same shape
    as the chain/deployer/lab-runner mounts.
    """
    svc = _compose("edge.yml")["services"]["edge"]
    assert "UIDGID" in svc["user"], "edge must run as the operator uid, not as root"
    entries = {e.split(":", 1)[0]: (e.split(":", 1)[1] if ":" in e else "") for e in svc["tmpfs"]}
    assert set(entries) == {"/tmp", "/var/cache/nginx", "/var/run"}
    for path in ("/var/cache/nginx", "/var/run"):
        opts = entries[path]
        assert "uid=${UID:-1000}" in opts and "gid=${GID:-1000}" in opts, (path, opts)
        mode = re.search(r"mode=(\d+)", opts)
        assert mode is not None and mode.group(1) == "1770", (path, opts)
        assert "1777" not in opts, (path, opts)
    assert entries["/tmp"] == "", "/tmp is already 1777 in the image, so a bare entry stays writable"


def test_lab_up_gates_on_the_real_stack_state():
    """`make lab-up` must run the state gate AFTER `up -d --wait` — the bug it exists for was invisible without it.

    `--wait` returns 0 as soon as every container is `running` at the instant it samples them, and a service that
    crash-loops under `restart: unless-stopped` is running a few hundred milliseconds at a time.
    """
    mk = (ROOT / "Makefile").read_text()
    m = re.search(r"^lab-up:.*\n((?:\t.*\n)+)", mk, re.M)
    assert m, "Makefile must expose a lab-up recipe"
    recipe = m.group(1)
    assert "scripts/ops/assert-stack-up.sh" in recipe, "lab-up must run the stack-state gate"
    assert "$(COMPOSE) config --services" in recipe, "the gate must be given the services compose really declares"
    assert "'$(COMPOSE_PROJECT_NAME)'" in recipe, "the gate must be given the compose project"
    assert "EDGE_PORT='$(EDGE_PORT)'" in recipe and "EDGE_BIND='$(EDGE_BIND)'" in recipe, \
        "the HTTPS probe must use the port/bind the stack was started with"
    assert recipe.index("up -d --wait") < recipe.index("assert-stack-up.sh"), \
        "the gate must run after `up -d --wait`, not before it"
    assert recipe.index("assert-stack-up.sh") < recipe.index("@$(MAKE) --no-print-directory verify-images"), \
        "a stack that is not up must be reported before image provenance is compared"


def _stack_up_stub(tmp_path, first, second=None):
    """A stub `docker` for scripts/ops/assert-stack-up.sh.

    `ps -a` prints the container ids of `first`; the second `ps` call (the observation window) answers from
    `second` (defaults to `first`). `inspect -f … <id>` prints that container's single line.
    """
    stub = tmp_path / "stub"
    stub.mkdir(exist_ok=True)
    for name, rows in (("map1", first), ("map2", second or first)):
        (stub / name).write_text("".join(f"{i}\t{row}\n" for i, row in enumerate(rows)))
    (stub / "count").write_text("0\n")
    docker = stub / "docker"
    docker.write_text(r"""#!/bin/sh
last=""
for a in "$@"; do last="$a"; done
case "$1" in
  ps)
    n=$(cat "$STUB/count"); n=$((n + 1)); echo "$n" > "$STUB/count"
    if [ "$n" -gt 1 ]; then cut -f1 "$STUB/map2"; else cut -f1 "$STUB/map1"; fi
    ;;
  inspect)
    map="$STUB/map1"
    if [ "$(cat "$STUB/count")" -gt 1 ]; then map="$STUB/map2"; fi
    awk -F'\t' -v id="$last" '$1 == id { print substr($0, index($0, "\t") + 1) }' "$map"
    ;;
esac
""")
    docker.chmod(0o755)
    return docker, stub


def _stack_up_line(svc, status="running", restarting="false", exitcode="0", restarts="0", health="none"):
    return f"{svc}|ecclab-standard-{svc}-1|{status}|{restarting}|{exitcode}|{restarts}|{health}"


_STACK_UP_SERVICES = ["api", "chain", "dashboard", "db", "deployer", "edge", "indexer", "lab-runner", "relayer"]


def _healthy_stack():
    # chain/api/db declare a healthcheck (stack.yml, db.yml); the rest do not, so their health is `none`.
    return [
        _stack_up_line("api", health="healthy"),
        _stack_up_line("chain", health="healthy"),
        _stack_up_line("dashboard"),
        _stack_up_line("db", health="healthy"),
        _stack_up_line("deployer", status="exited"),
        _stack_up_line("edge"),
        _stack_up_line("indexer"),
        _stack_up_line("lab-runner"),
        _stack_up_line("relayer"),
    ]


def _run_assert_stack_up(docker, stub, rows, second=None, observe="0", probe="0", extra_env=None):
    import os
    import subprocess

    env = {**os.environ, "DOCKER": str(docker), "STUB": str(stub), "EDGE_PROBE": probe,
           "OBSERVE_SECONDS": observe, "EDGE_PORT": "", "EDGE_BIND": ""}
    env.update(extra_env or {})
    return subprocess.run(["bash", str(ROOT / "scripts" / "ops" / "assert-stack-up.sh"),
                           "ecclab-standard", *_STACK_UP_SERVICES],
                          capture_output=True, text=True, env=env, timeout=60)


def test_assert_stack_up_accepts_a_healthy_stack_and_refuses_every_failure_mode(tmp_path):
    """The gate must say OK exactly when the stack is really up, and name the service when it is not.

    Every case below is a state `compose up -d --wait` returned 0 on in the past or can return 0 on: a healthy
    stack, a crash-looping container caught mid-restart, a container still `starting`, a one-shot that failed,
    a service that never got a container at all, and a restart that happens while the gate is looking.
    """
    rows = _healthy_stack()
    docker, stub = _stack_up_stub(tmp_path, rows)
    ok = _run_assert_stack_up(docker, stub, rows)
    assert ok.returncode == 0, ok.stderr
    assert "stack state OK" in ok.stdout

    restarting = [r for r in rows if not r.startswith("edge|")] + [_stack_up_line("edge", restarting="true")]
    docker, stub = _stack_up_stub(tmp_path, restarting)
    r = _run_assert_stack_up(docker, stub, restarting)
    assert r.returncode == 1 and "ecclab-standard-edge-1" in r.stderr and "restarting" in r.stderr, r.stderr

    starting = [row for row in rows if not row.startswith("api|")] + [_stack_up_line("api", health="starting")]
    docker, stub = _stack_up_stub(tmp_path, starting)
    r = _run_assert_stack_up(docker, stub, starting)
    assert r.returncode == 1 and "ecclab-standard-api-1" in r.stderr and "starting" in r.stderr, r.stderr

    failed_oneshot = [row for row in rows if not row.startswith("deployer|")] + [
        _stack_up_line("deployer", status="exited", exitcode="1")]
    docker, stub = _stack_up_stub(tmp_path, failed_oneshot)
    r = _run_assert_stack_up(docker, stub, failed_oneshot)
    assert r.returncode == 1 and "one-shot service deployer" in r.stderr, r.stderr

    missing = [row for row in rows if not row.startswith("edge|")]
    docker, stub = _stack_up_stub(tmp_path, missing)
    r = _run_assert_stack_up(docker, stub, missing)
    assert r.returncode == 1 and "service edge has 0 containers" in r.stderr, r.stderr

    # The crash-loop that is up at both samples: only the moving RestartCount gives it away.
    after = [row for row in rows if not row.startswith("edge|")] + [_stack_up_line("edge", restarts="1")]
    docker, stub = _stack_up_stub(tmp_path, rows, second=after)
    r = _run_assert_stack_up(docker, stub, rows, second=after, observe="1")
    assert r.returncode == 1 and "RestartCount 0 -> 1" in r.stderr, r.stderr

    # The same stack, observed again after the restart has settled, is healthy — the gate must not cry wolf.
    docker, stub = _stack_up_stub(tmp_path, after)
    r = _run_assert_stack_up(docker, stub, after, observe="1")
    assert r.returncode == 0, r.stderr


def test_assert_stack_up_waits_for_the_one_shot_service(tmp_path):
    """`--wait` may return while the deployer is still deploying: the gate waits (bounded), it does not cry wolf.

    A one-shot that never finishes is still a failure — after ONESHOT_WAIT_SECONDS the gate reports it.
    """
    rows = _healthy_stack()
    deploying = [row for row in rows if not row.startswith("deployer|")] + [_stack_up_line("deployer")]
    done = _healthy_stack()

    docker, stub = _stack_up_stub(tmp_path, deploying, second=done)
    r = _run_assert_stack_up(docker, stub, deploying, second=done, observe="0")
    assert r.returncode == 0, r.stderr

    docker, stub = _stack_up_stub(tmp_path, deploying)
    r = _run_assert_stack_up(docker, stub, deploying, observe="0", extra_env={"ONESHOT_WAIT_SECONDS": "1"})
    assert r.returncode == 1 and "one-shot service deployer" in r.stderr, r.stderr


def test_assert_stack_up_probes_the_published_edge(tmp_path):
    """The gate ends on the product path: the HTTPS edge must answer /api/health/live, not merely run."""
    import os

    rows = _healthy_stack()
    docker, stub = _stack_up_stub(tmp_path, rows)
    curl = stub / "curl"
    curl.write_text("#!/bin/sh\necho \"$@\" >> \"$STUB/curl.log\"\nexit \"${CURL_RC:-0}\"\n")
    curl.chmod(0o755)

    r = _run_assert_stack_up(docker, stub, rows, probe="1", extra_env={"PATH": f"{stub}:{os.environ['PATH']}",
                                                                    "CURL_RC": "7"})
    assert r.returncode == 1 and "did not answer" in r.stderr, r.stderr

    r = _run_assert_stack_up(docker, stub, rows, probe="1", extra_env={"PATH": f"{stub}:{os.environ['PATH']}",
                                                                    "CURL_RC": "0"})
    assert r.returncode == 0, r.stderr
    calls = (stub / "curl.log").read_text().splitlines()
    assert calls and all("/api/health/live" in c and c.startswith("-fsk https://127.0.0.1:8443") for c in calls), calls

