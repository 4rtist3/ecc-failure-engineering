"""CVE-2026-33895 — node-forge Ed25519 non-canonical S>=L malleability (maps to Track G)."""

import json
import shutil
from pathlib import Path

from lab.cve.reproductions import default_runner

_ASSET = Path(__file__).parent / "assets" / "node_forge_malleability.js"
VULN_VERSION = "1.3.3"
FIXED_VERSION = "1.4.0"


def interpret(observed: dict) -> bool:
    """Vulnerable iff both the valid signature AND the S+L variant verify (malleability)."""
    return bool(observed.get("valid_accepts")) and bool(observed.get("s_plus_l_accepts"))


def _run_version(workdir: Path, version: str, runner) -> dict:
    d = workdir / version.replace(".", "_")
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text('{"name":"repro","private":true}\n')
    inst = runner(["npm", "install", "--no-audit", "--no-fund", f"node-forge@{version}"], cwd=d)
    if getattr(inst, "returncode", 1) != 0:
        return {"error": "npm install failed", "reason": (getattr(inst, "stderr", "") or "")[:400]}
    shutil.copy(_ASSET, d / "run.js")
    res = runner(["node", "run.js"], cwd=d)
    return json.loads((getattr(res, "stdout", "") or "").strip() or "{}")


def attempt(workdir: Path, runner=default_runner, version: str = VULN_VERSION) -> dict:
    """Install node-forge in an isolated workdir and observe Ed25519 S+L acceptance (vuln vs fixed)."""
    try:
        workdir = Path(workdir)
        observed = _run_version(workdir, version, runner)
        if "error" in observed:
            return {"tier": "real_build", "component": "node-forge", "version": version,
                    "error": observed["error"], "reason": observed.get("reason", "node script error")}
        fixed = _run_version(workdir, FIXED_VERSION, runner)
        return {"tier": "real_build", "component": "node-forge", "version": version,
                "observed": observed, "control_fixed": fixed, "ok": interpret(observed)}
    except Exception as e:  # noqa: BLE001 — any toolchain failure is blocked, never reproduced
        return {"tier": "real_build", "component": "node-forge", "version": version,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/node_forge")
    print(json.dumps(attempt(wd), indent=2))
