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
FIXED_VERSION = "46.0.5"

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
    """Real-layer vulnerable iff the SECT curve is supported AND a small-order point is accepted."""
    return bool(observed.get("curve_supported")) and bool(observed.get("small_order_point_accepted"))


def _receiver_accepts(order: int, main_order: int, subgroup_check: bool) -> bool:
    """A receiver accepts a public point iff (no subgroup check) OR its order == the group order.

    This is exactly the check CVE-2026-26007 omits: without it, a small-order (subgroup) point
    is accepted; with it, the point is rejected.
    """
    if not subgroup_check:
        return True
    return order == main_order


def _class_demo() -> dict:
    """Run both receivers on a real small-order point; derive class_ok from their decisions."""
    from lab.common.invalid_curve import small_order_points

    pts = small_order_points(60)
    if not pts:
        return {"class_ok": False, "reason": "no small-order points generated"}
    (x, y), order, curve = pts[0]
    main_order = curve.n
    unchecked_accepts = _receiver_accepts(order, main_order, subgroup_check=False)
    checked_rejects = not _receiver_accepts(order, main_order, subgroup_check=True)
    # The failure class is shown iff the check-less receiver accepts AND the checked one rejects.
    class_ok = unchecked_accepts and checked_rejects
    return {"class_ok": class_ok, "unchecked_accepts": unchecked_accepts,
            "checked_rejects": checked_rejects, "small_order": order,
            "main_order": main_order, "point": [x, y]}


def attempt(workdir: Path, runner=default_runner, version: str = VULN_VERSION) -> dict:
    try:
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        probe = runner(["uv", "run", "--isolated", "--with", f"cryptography=={version}",
                        "python", "-c", _PROBE], cwd=workdir)
        observed = json.loads((getattr(probe, "stdout", "") or "").strip() or "{}")
        real_curve_supported = bool(observed.get("curve_supported"))
        # We do not have a constructed off-subgroup SECT witness here, so the real layer is
        # informational; the class demo carries the evidence.
        observed.setdefault("small_order_point_accepted", False)
        demo = _class_demo()
        return {"tier": "class_synthetic", "component": "pyca/cryptography", "version": version,
                "real_probe": observed, "class_demo": demo,
                "real_curve_supported": real_curve_supported,
                "ok": bool(demo.get("class_ok"))}
    except Exception as e:  # noqa: BLE001
        return {"tier": "class_synthetic", "component": "pyca/cryptography", "version": version,
                "error": type(e).__name__, "reason": str(e)[:400]}


if __name__ == "__main__":
    import sys
    wd = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("runtime/cve/pyca")
    print(json.dumps(attempt(wd), indent=2))
