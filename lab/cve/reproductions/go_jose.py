"""CVE-2016-9121 — go-jose ECDH-ES invalid-curve on the JWE receiver (maps to Track D).

Built in a golang Docker container (no local Go toolchain). The vulnerable version omits the
on-curve check on the received ephemeral key; the attempt tampers the epk to an off-curve
point and observes whether Decrypt rejects it.
"""

import json
from pathlib import Path

from lab.cve.reproductions import default_runner

_ASSET = Path(__file__).parent / "assets" / "go_jose_invalid_curve.go"
# A pre-1.0.4 commit of gopkg.in/square/go-jose.v1 (vulnerable).
VULN_PSEUDO = "v0.0.0-20160520012544-f8e60146c8f1"
FIXED_VERSION = "1.0.4"
_GO_IMAGE = "golang:1.21"


def interpret(observed: dict) -> bool:
    """Vulnerable iff the off-curve epk was NOT rejected by the receiver."""
    return observed.get("invalid_point_rejected") is False


def attempt(workdir: Path, runner=default_runner, image: str = _GO_IMAGE) -> dict:
    """Run the Go reproduction inside a golang container mounting an isolated workdir."""
    try:
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        (workdir / "main.go").write_text(_ASSET.read_text())
        script = (
            "set -e; cd /src; go mod init repro >/dev/null 2>&1 || true; "
            f"go get gopkg.in/square/go-jose.v1@{VULN_PSEUDO} >/dev/null 2>&1 || "
            "go get gopkg.in/square/go-jose.v1 >/dev/null 2>&1; "
            "go mod tidy >/dev/null 2>&1; go run main.go"
        )
        res = runner([
            "docker", "run", "--rm", "-v", f"{workdir}:/src", "-w", "/src", image,
            "bash", "-lc", script,
        ])
        if getattr(res, "returncode", 1) != 0 and not (getattr(res, "stdout", "") or "").strip():
            return {"tier": "real_build", "component": "go-jose", "version": VULN_PSEUDO,
                    "error": "go build/run failed", "reason": (getattr(res, "stderr", "") or "")[:400]}
        observed = json.loads((getattr(res, "stdout", "") or "").strip() or "{}")
        if "error" in observed:
            return {"tier": "real_build", "component": "go-jose", "version": VULN_PSEUDO,
                    "error": observed["error"], "reason": "go program error"}
        return {"tier": "real_build", "component": "go-jose", "version": VULN_PSEUDO,
                "observed": observed, "ok": interpret(observed)}
    except Exception as e:  # noqa: BLE001
        return {"tier": "real_build", "component": "go-jose", "version": VULN_PSEUDO,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/go_jose")
    print(json.dumps(attempt(wd), indent=2))
