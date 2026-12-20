"""Track G verifier adapters: wrap verifier policies behind one normalized verdict.

Verdicts: accept | reject | error | n_a. A crash or timeout is `error`, never a safe `reject`;
an unsupported scheme/curve is `n_a`, never a forgery.
"""

from lab.common.secp256k1 import CURVE, is_low_s, verify

Verdict = str


def _pub(f):
    return (int(f["pubkey"]["x"]), int(f["pubkey"]["y"]))


def _evm(f, *, enforce_low_s: bool) -> Verdict:
    if f.get("scheme") != "secp256k1":
        return "n_a"
    if "sig_bytes_hex" in f:
        # strict EVM policy expects a canonical 65-byte raw signature; DER/short bytes are malformed.
        return "reject"
    r, s = int(f["sig"]["r"]), int(f["sig"]["s"])
    z = int(f["message_hex"], 16)
    # The range check is NOT a policy knob: the deployed recovery primitive rejects r, s outside
    # [1, n-1] unconditionally (packages/crypto-vectors/src/policy.ts refuses a policy that claims
    # otherwise), so no profile can accept them and the adapter must not pretend one could.
    if not (0 < r < CURVE.n and 0 < s < CURVE.n):
        return "reject"
    if enforce_low_s and not is_low_s(s):
        return "reject"
    return "accept" if verify(_pub(f), z, r, s) else "reject"


def strict_evm(f) -> Verdict:
    return _evm(f, enforce_low_s=True)


def lax_evm(f) -> Verdict:
    return _evm(f, enforce_low_s=False)


def profile_evm(f, *, enforce_low_s: bool) -> Verdict:
    """Verifier policy built from deploy/profiles/<profile>.yaml (verifier.enforce_low_s).

    `verifier.check_range` is validated true by the profile loader and never reaches here: the range
    check cannot be switched off anywhere in the deployed stack.
    """
    return _evm(f, enforce_low_s=enforce_low_s)


def ed25519_na(f) -> Verdict:
    """The EVM verifier's answer for an Ed25519 input: it cannot verify it, so `reject`; for any other
    scheme this adapter does not apply (`n_a`).

    `build_d5` only calls it on secp256k1 fixtures (the `else` branch), so the `reject` arm is reached
    only by a direct call — `test_ed25519_na_rejects_an_ed25519_fixture` pins it.
    """
    return "n_a" if f.get("scheme") != "ed25519" else "reject"


def ed25519_strict(f) -> Verdict:
    """Reference Ed25519 verifier (pyca/cryptography): rejects non-canonical S >= L.

    ONLY a signature that does not verify is `reject` — pyca raises `InvalidSignature` for that and
    for a wrong-length signature. Anything else (a missing dependency, a public key or message that is
    not valid hex or not 32 bytes) means the vector or the environment is broken, not that the
    signature is invalid: it propagates, and `run_adapter` records `error` instead of a fabricated
    verdict. Same rule as `_evm`, where a malformed `sig` field propagates too.
    """
    if f.get("scheme") != "ed25519":
        return "n_a"
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pk = Ed25519PublicKey.from_public_bytes(bytes.fromhex(f["pubkey_hex"]))
    try:
        pk.verify(bytes.fromhex(f["sig_hex"]), bytes.fromhex(f["message_hex"]))
    except InvalidSignature:
        return "reject"
    return "accept"


_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _b64u(x: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))


def jwt_es256_policy(f, *, enforce_low_s: bool) -> Verdict:
    """JWT ES256 verifier mirroring services/backend/src/auth/verify.ts.

    `enforce_low_s` is the JWT enforcement point of SEC-V01 (the same verifier flag that governs
    the order verifier's low-s check). Pinned alg, kid-less single key, iss/aud/exp stay ON
    regardless: the weakness is exactly one control.
    """
    if f.get("scheme") != "jwt-es256":
        return "n_a"
    import json

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    parts = f["token"].split(".")
    if len(parts) != 3:
        return "reject"
    header, claims = json.loads(_b64u(parts[0])), json.loads(_b64u(parts[1]))
    if header.get("alg") != "ES256":
        return "reject"
    if claims.get("iss") != "ecclab-api" or claims.get("aud") != "ecclab-dapp" or "sub" not in claims:
        return "reject"
    if int(claims.get("exp", 0)) <= int(f["now"]):
        return "reject"
    sig = _b64u(parts[2])
    if len(sig) != 64:
        return "reject"
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < _P256_N and 0 < s < _P256_N):
        return "reject"
    if enforce_low_s and s > _P256_N >> 1:
        return "reject"
    pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(f["pubkey_hex"]))
    try:
        pk.verify(utils.encode_dss_signature(r, s), f"{parts[0]}.{parts[1]}".encode(), ec.ECDSA(hashes.SHA256()))
        return "accept"
    except InvalidSignature:
        return "reject"


def jwt_es256_strict(f) -> Verdict:
    return jwt_es256_policy(f, enforce_low_s=True)


def jwt_es256_weak(f) -> Verdict:
    """SEC-V01 OFF (G_weak_policy): canonical-signature check dropped."""
    return jwt_es256_policy(f, enforce_low_s=False)


def run_adapter(fn, f) -> Verdict:
    try:
        return fn(f)
    except Exception:
        return "error"
