"""Track G mutation corpus D5.

From one valid secp256k1 ECDSA signature over a fixed EIP-712 order digest, derive mutation
classes. Every fixture carries the message the verifier will check, the public key, and the
signature (as (r,s,v) or raw bytes), plus provenance and the policy label expected under the
strict EVM policy (low-s, in range, canonical, message-bound).
"""

from lab.common.ec import mul
from lab.common.eip712 import swap_order_digest
from lab.common.secp256k1 import CURVE, is_low_s, sign

# Fixed LAB key and nonce of the D5 corpus: public, deterministic fixtures so the mutation corpus
# regenerates byte-identically from source. Never a production key (docs/report/responsible-use.md).
_D = 0x9A7C4F2E11B3D8A6F50C9E7B2D14A6380F5C1E9B7A3D20F84C6E1B5A9D3F70C2
_K = 0x4D1F8B3E6A2C9057E1B4D7A0F3C6912E5A8D0B47F2E9C6315A4D7B0E3F1C8A62

_DOMAIN = {"name": "ECCLabSwapRouter", "version": "1", "chainId": "31337",
           "verifyingContract": "0x5FbDB2315678afecb367f032d93F642f64180aa3"}
_ORDER = {
    "owner": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "tokenIn": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
    "tokenOut": "0x8A791620dd6260079BF849Dc5567aDC3F2FdC318",
    "amountIn": "1000000000000000000",
    "minAmountOut": "900000000000000000",
    "recipient": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "nonce": "0",
    "deadline": "9999999999",
}


def _hex(z: int) -> str:
    return f"{z:064x}"


def _der(r: int, s: int) -> str:
    def _int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + len(b).to_bytes(1, "big") + b
    body = _int(r) + _int(s)
    return (b"\x30" + len(body).to_bytes(1, "big") + body).hex()


def generate() -> list[dict]:
    pub = mul(CURVE, _D, CURVE.G)
    z = int.from_bytes(swap_order_digest(_DOMAIN, _ORDER), "big")
    r, s, v = sign(_D, z, _K, recovery=True)
    if not is_low_s(s):
        s, v = CURVE.n - s, v ^ 1
    pk = {"x": str(pub[0]), "y": str(pub[1])}
    base = {"pubkey": pk, "scheme": "secp256k1"}

    # field mutation: change recipient → different digest, same signature.
    mutated_order = {**_ORDER, "recipient": "0x0000000000000000000000000000000000000001"}
    z_field = int.from_bytes(swap_order_digest(_DOMAIN, mutated_order), "big")

    fx = [
        {"id": "G-valid-0", "class": "valid", "message_hex": _hex(z),
         "sig": {"r": str(r), "s": str(s), "v": v}, "expected_policy": "accept",
         "provenance": "canonical low-s signature over the order digest", **base},
        {"id": "G-malleable-0", "class": "malleable", "message_hex": _hex(z),
         "sig": {"r": str(r), "s": str(CURVE.n - s), "v": v ^ 1}, "expected_policy": "reject",
         "provenance": "high-s twin s' = n - s (malleable)", **base},
        {"id": "G-range-0", "class": "range", "message_hex": _hex(z),
         "sig": {"r": str(r), "s": "0", "v": v}, "expected_policy": "reject",
         "provenance": "s = 0 (out of range)", **base},
        {"id": "G-field-0", "class": "field", "message_hex": _hex(z_field),
         "sig": {"r": str(r), "s": str(s), "v": v}, "expected_policy": "reject",
         "provenance": "recipient changed after signing; signature over original digest", **base},
        {"id": "G-encoding-0", "class": "encoding", "message_hex": _hex(z),
         "sig_bytes_hex": _der(r, s), "expected_policy": "reject",
         "provenance": "DER encoding where strict EVM policy expects 65-byte raw", **base},
        {"id": "G-length-0", "class": "length", "message_hex": _hex(z),
         "sig_bytes_hex": (r.to_bytes(32, "big") + s.to_bytes(32, "big"))[:63].hex(), "expected_policy": "reject",
         "provenance": "63-byte truncated signature", **base},
    ]
    return fx
