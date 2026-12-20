"""CVE-2026-26007 — pyca/cryptography missing subgroup validation for SECT curves (Track D).

Two layers, both honest:
  * real probe: install cryptography==<version> in an isolated uv environment and report its
    version and whether SECT (binary) curves are available on this platform's OpenSSL. We do
    NOT construct a real off-subgroup SECT witness: that needs GF(2^m) arithmetic to find a
    small-order point on a binary curve, which is out of scope here. So the real layer is
    informational only.
  * class demo: demonstrate the *failure class* (accepting a small-order / subgroup point) by
    actually running two Track-D receivers — one that validates subgroup membership and one
    that does not — on a genuine small-order point from lab.common.invalid_curve, and deriving
    the result from their accept/reject decisions. This is CLASS-LEVEL SYNTHETIC (our toy
    receiver, not the pyca binary), so it caps at partially_reproduced.
"""
import json
from pathlib import Path

from lab.cve.reproductions import default_runner

VULN_VERSION = "45.0.0"   # < 46.0.5, vulnerable
# Không có hằng FIXED_VERSION ở đây: module này không dựng bản đã vá, control của nó là cặp receiver
# Track-D trong tiến trình (`_class_demo`).

_PROBE = (
    "import json\n"
    "try:\n"
    "    from cryptography.hazmat.primitives.asymmetric import ec\n"
    "    import cryptography\n"
    "    supported=True\n"
    "    try:\n"
    "        ec.SECT163K1()\n"
    "    except Exception:\n"
    "        supported=False\n"
    "    ok_load=False\n"
    "    try:\n"
    "        from cryptography.hazmat.primitives.serialization import load_der_public_key  # noqa\n"
    "        ok_load=True\n"
    "    except Exception:\n"
    "        ok_load=False\n"
    "    print(json.dumps({'version':cryptography.__version__,'sect_class_exists':True,'curve_supported':supported,'api':ok_load}))\n"
    "except Exception as e:\n"
    "    print(json.dumps({'error':str(e)}))\n"
)


def interpret(observed: dict) -> bool:
    """Real-layer vulnerable iff the SECT curve is supported AND a small-order point is accepted.

    The real layer never sets `small_order_point_accepted` (we do not build a GF(2^m) off-subgroup
    witness), so `interpret` is False for every attempt this module can actually produce — the
    class demo below is what carries the evidence. Never infer the missing field.
    """
    return bool(observed.get("curve_supported")) and bool(observed.get("small_order_point_accepted"))


def _class_demo() -> dict:
    """Run BOTH real Track-D receivers on a genuine small-order point; derive class_ok from their answers.

    The scalar is a synthetic constant for the toy receiver — it is never written to the dossier and
    never a production key. The verdict is the two receivers' own accept/reject decisions, not a
    restatement of the definition of the check.
    """
    from lab.common.invalid_curve import small_order_points
    from lab.track_d.oracle import EcdhOracle

    pts = small_order_points(60)
    if not pts:
        return {"class_ok": False, "reason": "no small-order points generated"}
    P, order, _curve = pts[0]
    d = 0x5EEDC0DE  # synthetic static scalar of the toy receiver; guess is its residue mod `order`
    guess = d % order
    unchecked = EcdhOracle(d, validate=False)  # the missing-subgroup-check receiver
    checked = EcdhOracle(d, validate=True)     # the fixed receiver
    unchecked_accepts = unchecked.query(P, guess)
    checked_accepts = checked.query(P, guess)
    # The failure class is shown iff the check-less receiver answers AND the checked one refuses.
    return {"class_ok": unchecked_accepts and not checked_accepts,
            "unchecked_accepts": unchecked_accepts,
            "checked_accepts": checked_accepts,
            "checked_rejects": not checked_accepts,
            "small_order": order,
            "point": [P[0], P[1]],
            "receivers": [repr(unchecked), repr(checked)]}


def attempt(workdir: Path, runner=default_runner, version: str = VULN_VERSION,
            raw_log_dir: Path | None = None) -> dict:
    try:
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        probe = runner(["uv", "run", "--isolated", "--with", f"cryptography=={version}",
                        "python", "-c", _PROBE], cwd=workdir)
        stdout = (getattr(probe, "stdout", "") or "").strip()
        if raw_log_dir is not None:  # the probe's own stdout IS the evidence; the dossier only parses it
            raw_log_dir.mkdir(parents=True, exist_ok=True)
            (raw_log_dir / f"pyca-cryptography-{version}.stdout.json").write_text(stdout + "\n")
        observed = json.loads(stdout or "{}")
        real_curve_supported = bool(observed.get("curve_supported"))
        # We do not have a constructed off-subgroup SECT witness here, so the real layer is
        # informational; the class demo carries the evidence. `interpret(observed)` stays False.
        demo = _class_demo()
        logs = sorted(str(p) for p in raw_log_dir.glob("pyca-cryptography-*.stdout.json")) if raw_log_dir else []
        return {"tier": "class_synthetic", "component": "pyca/cryptography", "version": version,
                "real_probe": observed, "class_demo": demo,
                "real_curve_supported": real_curve_supported,
                "real_layer_vulnerable": interpret(observed),
                "ok": bool(demo.get("class_ok")), "raw_logs": logs}
    except Exception as e:  # noqa: BLE001
        return {"tier": "class_synthetic", "component": "pyca/cryptography", "version": version,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/pyca")
    print(json.dumps(attempt(wd), indent=2))
