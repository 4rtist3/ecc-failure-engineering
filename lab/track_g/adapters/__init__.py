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
    if not (0 < r < CURVE.n and 0 < s < CURVE.n):
        return "reject"
    if enforce_low_s and not is_low_s(s):
        return "reject"
    return "accept" if verify(_pub(f), z, r, s) else "reject"


def strict_evm(f) -> Verdict:
    return _evm(f, enforce_low_s=True)


def lax_evm(f) -> Verdict:
    return _evm(f, enforce_low_s=False)


def ed25519_na(f) -> Verdict:
    return "n_a" if f.get("scheme") != "ed25519" else "reject"


def run_adapter(fn, f) -> Verdict:
    try:
        return fn(f)
    except Exception:
        return "error"
