"""Track G cross-library differential: the SAME fixture through five independent libraries.

Each library answers one question only: "is this a valid signature for this key and message?" -- raw
library behaviour, NO policy (low-s / range / alg / exp checks are the verifier policies in
`adapters/__init__.py`). Disagreement between libraries is what reveals a canonicalization or
validation bug. A cell is (verdict, reason) with verdict in {accept, reject, error, N/A}:
  - N/A   : the library genuinely does not support that scheme/curve, or is unavailable here (reason says which)
  - error : the library could not be run / crashed -- never folded into reject
Libraries (`LIBRARIES`): pyca (cryptography), secp256k1_ref (in-repo lab.common.secp256k1), openssl
(CLI, library-level `pkeyutl`/`dgst`), bouncycastle (bcprov in the ecclab/bc image; see `bc_*` below)
and node_forge (node-forge@1.3.3; its verdicts come from the committed run log `node_forge/verdicts.json`,
refreshed by `scripts/d5_node_forge_refresh.sh` — see `nf_*` below).
"""

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from lab.common.hashing import sha256_text

LIBRARIES = ("pyca", "secp256k1_ref", "openssl", "bouncycastle", "node_forge")
NA = "N/A"
BC_DIR = Path(__file__).resolve().parent / "bc"
BC_CACHE = BC_DIR / "verdicts.json"
BC_IMAGE = "ecclab/bc"
BC_VERSION = "bcprov-jdk18on 1.78.1"
NF_VERSION = "1.3.3"
NF_DIR = Path(__file__).resolve().parent / "node_forge"
NF_CACHE = NF_DIR / "verdicts.json"

# SubjectPublicKeyInfo prefixes (uncompressed point follows).
_SPKI = {
    "secp256k1": bytes.fromhex("3056301006072a8648ce3d020106052b8104000a034200"),
    "p256": bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200"),
    "ed25519": bytes.fromhex("302a300506032b6570032100"),
}


def _der_int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + _der_len(len(b)) + b


def _der_len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else b"\x81" + bytes([n])


def der_sig(r: int, s: int) -> bytes:
    body = _der_int(r) + _der_int(s)
    return b"\x30" + _der_len(len(body)) + body


def _b64u(x: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))


def normalize(f) -> dict | None:
    """Fixture -> {kind, pub, msg, sig, curve}; None if the scheme is unknown to the differential."""
    sch = f.get("scheme")
    if sch == "secp256k1":
        pub = b"\x04" + int(f["pubkey"]["x"]).to_bytes(32, "big") + int(f["pubkey"]["y"]).to_bytes(32, "big")
        sig = bytes.fromhex(f["sig_bytes_hex"]) if "sig_bytes_hex" in f else der_sig(int(f["sig"]["r"]), int(f["sig"]["s"]))
        return {"kind": "secp256k1-digest", "curve": "secp256k1", "pub": pub, "msg": bytes.fromhex(f["message_hex"]), "sig": sig}
    if sch == "ed25519":
        return {"kind": "ed25519", "curve": "ed25519", "pub": bytes.fromhex(f["pubkey_hex"]),
                "msg": bytes.fromhex(f["message_hex"]), "sig": bytes.fromhex(f["sig_hex"])}
    if sch == "jwt-es256":
        h, c, s = f["token"].split(".")
        raw = _b64u(s)
        sig = der_sig(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")) if len(raw) == 64 else raw
        return {"kind": "p256-sha256", "curve": "p256", "pub": bytes.fromhex(f["pubkey_hex"]),
                "msg": f"{h}.{c}".encode(), "sig": sig}
    return None


def _unsupported(f, lib):
    return NA, f"{lib} does not support scheme {f.get('scheme')!r}"


def pyca(f):
    n = normalize(f)
    if n is None:
        return _unsupported(f, "pyca")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        if n["kind"] == "ed25519":
            Ed25519PublicKey.from_public_bytes(n["pub"]).verify(n["sig"], n["msg"])
        else:
            curve = ec.SECP256K1() if n["curve"] == "secp256k1" else ec.SECP256R1()
            pk = ec.EllipticCurvePublicKey.from_encoded_point(curve, n["pub"])
            algo = ec.ECDSA(utils.Prehashed(hashes.SHA256())) if n["kind"] == "secp256k1-digest" else ec.ECDSA(hashes.SHA256())
            pk.verify(n["sig"], n["msg"], algo)
        return "accept", None
    except (InvalidSignature, ValueError):  # bad signature or malformed encoding: the library refused it
        return "reject", None


def secp256k1_ref(f):
    if f.get("scheme") != "secp256k1":
        return NA, "in-repo reference implements secp256k1 ECDSA only"
    from cryptography.hazmat.primitives.asymmetric import utils

    from lab.common.secp256k1 import verify

    n = normalize(f)
    try:
        r, s = utils.decode_dss_signature(n["sig"])
    except ValueError:
        return "reject", None
    pub = (int(f["pubkey"]["x"]), int(f["pubkey"]["y"]))
    return ("accept" if verify(pub, int(f["message_hex"], 16), r, s) else "reject"), None


def openssl_version() -> str | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=20).stdout.split()
    return " ".join(out[:2]) if len(out) >= 2 else None


def openssl(f):
    n = normalize(f)
    if n is None:
        return _unsupported(f, "openssl")
    exe = shutil.which("openssl")
    if not exe:
        return NA, "library unavailable in this environment (no openssl binary)"
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "pub.der").write_bytes(_SPKI[n["curve"]] + n["pub"])
        (d / "msg").write_bytes(n["msg"])
        (d / "sig").write_bytes(n["sig"])
        key = ["-pubin", "-inkey", str(d / "pub.der"), "-keyform", "DER"]
        if n["kind"] == "p256-sha256":
            cmd = [exe, "dgst", "-sha256", "-verify", str(d / "pub.der"), "-keyform", "DER",
                   "-signature", str(d / "sig"), str(d / "msg")]
        elif n["kind"] == "ed25519":
            cmd = [exe, "pkeyutl", "-verify", *key, "-rawin", "-in", str(d / "msg"), "-sigfile", str(d / "sig")]
        else:
            cmd = [exe, "pkeyutl", "-verify", *key, "-in", str(d / "msg"), "-sigfile", str(d / "sig")]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode == 0 and ("Verified Successfully" in p.stdout or "Verified OK" in p.stdout):  # pkeyutl / dgst wording
        return "accept", None
    # rc 1 is also what a key-load / usage error returns, so only call it a reject when openssl says the
    # SIGNATURE failed: "Signature Verification Failure" (pkeyutl), "Verification failure" / "Error verifying data"
    # (dgst: bad or malformed DER sig), "Error reading signature file" (unparseable sig). Anything else is an error.
    out = (p.stdout + p.stderr).lower()
    if p.returncode in (0, 1) and any(m in out for m in ("verification failure", "error verifying data", "error reading signature")):
        return "reject", None
    return "error", f"openssl exit {p.returncode}"


# ---- Bouncy Castle (JVM; runs in the ecclab/bc image) -------------------------------------------------
def bc_line(f) -> str | None:
    n = normalize(f)
    return None if n is None else "\t".join([n["kind"], n["pub"].hex(), n["msg"].hex(), n["sig"].hex()])


def _line_key(line: str) -> str:
    return sha256_text(line)


def bc_docker_available() -> bool:
    docker = shutil.which("docker")
    if not docker:
        return False
    try:
        return subprocess.run([docker, "image", "inspect", BC_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


def bc_run(lines: list[str]) -> list[str]:
    """Run the lines through the ecclab/bc image (host with docker). Returns one verdict per line."""
    p = subprocess.run(["docker", "run", "--rm", "-i", BC_IMAGE], input="\n".join(lines) + "\n",
                       capture_output=True, text=True, timeout=300)
    out = p.stdout.splitlines()
    if p.returncode != 0 or not out or not out[0].startswith("BC ") or len(out) != len(lines) + 1:
        raise RuntimeError(f"bc image failed: rc={p.returncode} {p.stderr[:200]}")
    return out[1:]


def bc_inputs(fixtures: list[dict]) -> list[str]:
    return sorted({ln for ln in (bc_line(f) for f in fixtures) if ln})


def bc_write_cache(lines: list[str], verdicts: list[str]) -> Path:
    """Commit the BC run log (inputs hashed, so a stale log is detectable and falls back to N/A)."""
    assert len(lines) == len(verdicts)
    BC_CACHE.write_text(json.dumps({"library": BC_VERSION, "image": BC_IMAGE,
                                    "verdicts": {_line_key(a): v for a, v in zip(lines, verdicts)}},
                                   indent=2, sort_keys=True) + "\n")
    return BC_CACHE


def bouncycastle_version() -> str:
    return BC_VERSION


def bouncycastle_available(fixtures: list[dict]) -> bool:
    """True when every fixture can get a REAL BC verdict here: the ecclab/bc image is present, or the
    committed run log covers every input. The adapter itself still answers N/A with its own reason; this
    is the predicate a caller uses to SKIP (with a reason) instead of failing on a host that has neither.
    """
    lines = [ln for ln in (bc_line(f) for f in fixtures) if ln]
    if bc_docker_available():
        return True
    try:
        verdicts = json.loads(BC_CACHE.read_text()).get("verdicts", {})
    except (OSError, json.JSONDecodeError):
        return False
    return all(verdicts.get(_line_key(ln)) for ln in lines)


def bouncycastle(f):
    line = bc_line(f)
    if line is None:
        return _unsupported(f, "bouncycastle")
    if bc_docker_available():
        v = bc_run([line])[0]
    else:
        cache = json.loads(BC_CACHE.read_text()) if BC_CACHE.exists() else {"verdicts": {}}
        v = cache["verdicts"].get(_line_key(line))
        if v is None:
            return NA, "library unavailable in this environment (no docker/JVM and no recorded BC run for this input)"
    if v.startswith("error"):
        return "error", v
    return v, None


# ---- node-forge (JS; raw library verification through the committed run log) -------------------------
def nf_inputs(fixtures: list[dict]) -> list[str]:
    """Normalized Ed25519 fixtures for lab/track_g/adapters/node_forge/verify.js.

    node-forge 1.3.3 only implements Ed25519 verification (its pki layer exposes RSA public keys; there is no
    ECDSA verifier), so ECDSA/P-256 fixtures are reported N/A by the adapter rather than as errors.
    """
    out = []
    for f in fixtures:
        n = normalize(f)
        if n is not None and n["kind"] == "ed25519":
            out.append("\t".join([n["kind"], n["pub"].hex(), n["msg"].hex(), n["sig"].hex()]))
    return sorted(set(out))


def nf_write_cache(lines: list[str], verdicts: list[str]) -> Path:
    """Commit the node-forge@1.3.3 run log (inputs hashed; refresh with scripts/d5_node_forge_refresh.sh)."""
    assert len(lines) == len(verdicts), f"{len(lines)} lines vs {len(verdicts)} verdicts"
    for v in verdicts:
        assert v.startswith(("accept", "reject", "error")), f"unexpected node-forge verdict: {v!r}"
    NF_DIR.mkdir(parents=True, exist_ok=True)
    NF_CACHE.write_text(json.dumps({"library": f"node-forge {NF_VERSION}", "verdicts": {_line_key(a): v for a, v in zip(lines, verdicts)}},
                                   indent=2, sort_keys=True) + "\n")
    return NF_CACHE


def node_forge(f):
    if f.get("scheme") != "ed25519":
        return NA, "node-forge 1.3.3 adapter verifies Ed25519 only; ECDSA/P-256 is not supported"
    line = bc_line(f)
    if line is None:
        return _unsupported(f, "node_forge")
    cache = json.loads(NF_CACHE.read_text()) if NF_CACHE.exists() else {"verdicts": {}}
    v = cache["verdicts"].get(_line_key(line))
    if v is None:
        return NA, "library unavailable in this environment (no recorded node-forge run for this input; refresh: scripts/d5_node_forge_refresh.sh)"
    if v.startswith("error"):
        return "error", v
    return v, None


def differential(f) -> dict:
    """{library: {"verdict": ..., "reason": ...?}} for one fixture, across all five libraries."""
    cells = {}
    for name, fn in (("pyca", pyca), ("secp256k1_ref", secp256k1_ref), ("openssl", openssl),
                     ("bouncycastle", bouncycastle), ("node_forge", node_forge)):
        try:
            v, reason = fn(f)
        except Exception as e:  # a crash is `error`, never a quiet reject
            v, reason = "error", type(e).__name__
        cells[name] = {"verdict": v, **({"reason": reason} if reason else {})}
    return cells
