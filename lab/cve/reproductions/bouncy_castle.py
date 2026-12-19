"""CVE-2015-7940 — Bouncy Castle invalid-curve ECDH (maps to Track D).

Downloads bcprov jars from Maven Central and runs BcInvalidCurve.java (local JDK) against the
vulnerable 1.50 and the fixed 1.51 as a before/after. interpret() decides on the vulnerable
run: the off-curve point was accepted by the ECDH agreement.
"""

import json
from pathlib import Path

from lab.cve.reproductions import default_runner

_ASSET = Path(__file__).parent / "assets" / "BcInvalidCurve.java"
VULN_VERSION = "1.50"
FIXED_VERSION = "1.51"
_MAVEN = "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk15on"


def interpret(observed: dict) -> bool:
    """Vulnerable iff the off-curve point was accepted by the ECDH agreement."""
    return bool(observed.get("invalid_accepted"))


def _jar(workdir: Path, version: str, runner) -> Path:
    jar = workdir / f"bcprov-{version}.jar"
    if not jar.exists():
        url = f"{_MAVEN}/{version}/bcprov-jdk15on-{version}.jar"
        runner(["curl", "-fsSL", "-o", str(jar), url])
    return jar


def _run_version(workdir: Path, version: str, runner, raw_log_dir: Path | None = None) -> dict:
    jar = _jar(workdir, version, runner)
    if not jar.exists() or jar.stat().st_size == 0:
        return {"error": "jar download failed", "version": version}
    sep = ":"
    comp = runner(["javac", "-cp", str(jar), "-d", str(workdir), str(workdir / "BcInvalidCurve.java")])
    if getattr(comp, "returncode", 1) != 0:
        return {"error": "javac failed", "version": version, "reason": (getattr(comp, "stderr", "") or "")[:300]}
    res = runner(["java", "-cp", f"{jar}{sep}{workdir}", "BcInvalidCurve"])
    stdout = (getattr(res, "stdout", "") or "").strip()
    if raw_log_dir is not None:  # the tool's own stdout IS the evidence; the dossier only parses it
        raw_log_dir.mkdir(parents=True, exist_ok=True)
        (raw_log_dir / f"bcprov-{version}.stdout.json").write_text(stdout + "\n")
    return json.loads(stdout or "{}")


def attempt(workdir: Path, runner=default_runner, raw_log_dir: Path | None = None) -> dict:
    try:
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        (workdir / "BcInvalidCurve.java").write_text(_ASSET.read_text())
        vuln = _run_version(workdir, VULN_VERSION, runner, raw_log_dir)
        if vuln.get("error"):
            return {"tier": "real_build", "component": "bouncycastle", "version": VULN_VERSION,
                    "error": vuln["error"], "reason": vuln.get("reason", "")}
        fixed = _run_version(workdir, FIXED_VERSION, runner, raw_log_dir)
        logs = sorted(str(p) for p in raw_log_dir.glob("bcprov-*.stdout.json")) if raw_log_dir else []
        return {"tier": "real_build", "component": "bouncycastle", "version": VULN_VERSION,
                "observed": vuln, "control_fixed": fixed, "ok": interpret(vuln), "raw_logs": logs}
    except Exception as e:  # noqa: BLE001
        return {"tier": "real_build", "component": "bouncycastle", "version": VULN_VERSION,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/bouncy_castle")
    print(json.dumps(attempt(wd), indent=2))
