"""EIP-712 SwapOrder digest and strict-policy recovery (secp256k1)."""

from eth_abi import encode
from eth_account import Account
from eth_utils import keccak

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
DOMAIN_TYPEHASH = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
SWAP_ORDER_TYPEHASH = keccak(
    text="SwapOrder(address owner,address tokenIn,address tokenOut,uint256 amountIn,"
    "uint256 minAmountOut,address recipient,uint256 nonce,uint256 deadline)"
)
_FIELDS = [
    ("owner", "address"),
    ("tokenIn", "address"),
    ("tokenOut", "address"),
    ("amountIn", "uint256"),
    ("minAmountOut", "uint256"),
    ("recipient", "address"),
    ("nonce", "uint256"),
    ("deadline", "uint256"),
]


def domain_separator(domain: dict) -> bytes:
    return keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [
                DOMAIN_TYPEHASH,
                keccak(text=domain["name"]),
                keccak(text=domain["version"]),
                int(domain["chainId"]),
                domain["verifyingContract"],
            ],
        )
    )


def swap_order_digest(domain: dict, order: dict) -> bytes:
    values = [int(order[name]) if typ == "uint256" else order[name] for name, typ in _FIELDS]
    struct_hash = keccak(encode(["bytes32"] + [t for _, t in _FIELDS], [SWAP_ORDER_TYPEHASH] + values))
    return keccak(b"\x19\x01" + domain_separator(domain) + struct_hash)


def recover_strict(digest: bytes, signature: str) -> str:
    """Recover signer address; raise ValueError for malformed, bad v, or high-s signatures."""
    raw = bytes.fromhex(signature.removeprefix("0x"))
    if len(raw) != 65:
        raise ValueError("signature must be 65 bytes")
    s = int.from_bytes(raw[32:64], "big")
    if raw[64] not in (27, 28):
        raise ValueError("invalid v")
    if s > SECP256K1_N // 2:
        raise ValueError("high-s signature rejected")
    return Account._recover_hash(digest, signature=raw)
