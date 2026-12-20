"""CVE-2016-9121 — go-jose ECDH-ES invalid-curve on the JWE receiver (maps to Track D).

Built in a golang Docker container (no local Go toolchain). The vulnerable version (v1.0.3)
forwards an off-curve ephemeral key into key agreement with no curve check; v1.0.4 rejects
it at the jose layer ("X/Y are not on declared curve"). On a modern Go stdlib the forwarded
point is caught by crypto/elliptic (panic), so this confirms the missing check + its fix but
not a silent end-to-end key leak -> partial.
"""

import json
from pathlib import Path

from lab.cve.reproductions import default_runner

_ASSET = Path(__file__).parent / "assets" / "go_jose_invalid_curve.go"
VULN_VERSION = "v1.0.3"
FIXED_VERSION = "v1.0.4"
_GO_IMAGE = "golang:1.21"
_SCRIPT = (
    "export PATH=$PATH:/usr/local/go/bin; export GOFLAGS=-mod=mod; cd /src; "
    "go mod init repro >/dev/null 2>&1 || true; "
    "go get gopkg.in/square/go-jose.v1@{ver} >/dev/null 2>&1; "
    "go mod tidy >/dev/null 2>&1; go run main.go"
)


def interpret(observed: dict) -> bool:
    """Vulnerable iff the off-curve epk was NOT rejected by the go-jose layer."""
    return observed.get("invalid_point_rejected") is False


def _run_version(workdir: Path, version: str, runner, image: str, raw_log_dir: Path | None = None) -> dict:
    d = workdir / version.replace(".", "_")
    d.mkdir(parents=True, exist_ok=True)
    (d / "main.go").write_text(_ASSET.read_text())
    res = runner([
        "docker", "run", "--rm", "-v", f"{d}:/src", "-w", "/src", image,
        "bash", "-c", _SCRIPT.format(ver=version),
    ])
    out = (getattr(res, "stdout", "") or "").strip()
    if raw_log_dir is not None:  # the program's own stdout IS the evidence; the dossier only parses it
        raw_log_dir.mkdir(parents=True, exist_ok=True)
        (raw_log_dir / f"go-jose-{version.lstrip('v')}.stdout.json").write_text(out + "\n")
    return json.loads(out or "{}")


def attempt(workdir: Path, runner=default_runner, image: str = _GO_IMAGE,
            raw_log_dir: Path | None = None) -> dict:
    try:
        workdir = Path(workdir).resolve()
        vuln = _run_version(workdir, VULN_VERSION, runner, image, raw_log_dir)
        if vuln.get("error") or "invalid_point_rejected" not in vuln:
            return {"tier": "real_build", "component": "go-jose", "version": VULN_VERSION,
                    "error": vuln.get("error", "no observation"), "reason": vuln.get("detail", "")[:400]}
        fixed = _run_version(workdir, FIXED_VERSION, runner, image, raw_log_dir)
        if fixed.get("error") or "invalid_point_rejected" not in fixed:
            # Control hỏng thì không có phép đối chiếu trước/sau: trả attempt lỗi như phía vulnerable.
            return {"tier": "real_build", "component": "go-jose", "version": VULN_VERSION,
                    "error": fixed.get("error", "no observation"), "reason": fixed.get("detail", "")[:400]}
        ok = interpret(vuln)
        # flaw confirmed, but stdlib backstop (not a silent key leak) -> partial
        partial = ok and vuln.get("outcome") == "stdlib_backstop"
        logs = sorted(str(p) for p in raw_log_dir.glob("go-jose-*.stdout.json")) if raw_log_dir else []
        return {"tier": "real_build", "component": "go-jose", "version": VULN_VERSION,
                "observed": vuln, "control_fixed": fixed, "ok": ok, "partial": partial, "raw_logs": logs}
    except Exception as e:  # noqa: BLE001
        return {"tier": "real_build", "component": "go-jose", "version": VULN_VERSION,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/go_jose")
    print(json.dumps(attempt(wd), indent=2))
