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


def _run_version(workdir: Path, version: str, runner, raw_log_dir: Path | None = None) -> dict:
    d = workdir / version.replace(".", "_")
    d.mkdir(parents=True, exist_ok=True)
    (d / "package.json").write_text('{"name":"repro","private":true}\n')
    inst = runner(["npm", "install", "--no-audit", "--no-fund", f"node-forge@{version}"], cwd=d)
    if getattr(inst, "returncode", 1) != 0:
        return {"error": "npm install failed", "reason": (getattr(inst, "stderr", "") or "")[:400]}
    shutil.copy(_ASSET, d / "run.js")
    res = runner(["node", "run.js"], cwd=d)
    out = (getattr(res, "stdout", "") or "").strip()
    if raw_log_dir is not None:  # the script's own stdout IS the evidence; the dossier only parses it
        raw_log_dir.mkdir(parents=True, exist_ok=True)
        (raw_log_dir / f"node-forge-{version}.stdout.json").write_text(out + "\n")
    return json.loads(out or "{}")


def attempt(workdir: Path, runner=default_runner, raw_log_dir: Path | None = None) -> dict:
    """Install node-forge in an isolated workdir and observe Ed25519 S+L acceptance (vuln vs fixed).

    The vulnerable build is always VULN_VERSION: a caller-chosen version could name the patched build, which
    would run it twice into the same sub-directory and overwrite the same raw log, collapsing the
    before/after comparison this attempt exists to make.
    """
    try:
        workdir = Path(workdir)
        observed = _run_version(workdir, VULN_VERSION, runner, raw_log_dir)
        if "error" in observed:
            return {"tier": "real_build", "component": "node-forge", "version": VULN_VERSION,
                    "error": observed["error"], "reason": observed.get("reason", "node script error")}
        fixed = _run_version(workdir, FIXED_VERSION, runner, raw_log_dir)
        if "error" in fixed:
            # Control hỏng thì không có phép đối chiếu trước/sau: trả attempt lỗi như phía vulnerable.
            return {"tier": "real_build", "component": "node-forge", "version": VULN_VERSION,
                    "error": fixed["error"], "reason": fixed.get("reason", "node script error")}
        logs = sorted(str(p) for p in raw_log_dir.glob("node-forge-*.stdout.json")) if raw_log_dir else []
        return {"tier": "real_build", "component": "node-forge", "version": VULN_VERSION,
                "observed": observed, "control_fixed": fixed, "ok": interpret(observed), "raw_logs": logs}
    except Exception as e:  # noqa: BLE001 — any toolchain failure is blocked, never reproduced
        return {"tier": "real_build", "component": "node-forge", "version": VULN_VERSION,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/node_forge")
    print(json.dumps(attempt(wd), indent=2))
