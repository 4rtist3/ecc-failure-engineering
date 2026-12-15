"""Minimal JSON-RPC + ABI client for the lab anvil chain (Task 12).

No web3.py dependency: the `ecclab/lab` image ships Python + eth-account + eth-abi only
(see deploy/docker/lab.Dockerfile), never a Solidity/foundry toolchain. This module talks
JSON-RPC directly over stdlib `urllib` and encodes calls with `eth_abi`/`eth_utils`, so a
Track E experiment or an integration test can submit a signed SwapOrder and read balances
from a container that has no `cast`/`anvil` binary — only the chain's RPC port, exactly as
the compose stack's `lab-runner` service is wired (RPC_URL=http://chain:8545, Proposal 7.8).

Chain bootstrap/deploy themselves are NOT reinvented here: callers reuse
`scripts/chain/{up,reset,down}.sh` (anvil + forge Deploy/Seed) or the compose `chain`/`deployer`
services, then point this client at the resulting RPC URL and `deployments/<chainId>.json`.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak


class JsonRpcError(RuntimeError):
    """The node returned a JSON-RPC error object (e.g. a reverted eth_call or rejected tx)."""


class ChainRPC:
    """Tiny synchronous JSON-RPC client. One instance per RPC URL."""

    def __init__(self, url: str, timeout: float = 30.0):
        self.url = url
        self.timeout = timeout
        self._id = 0

    def _request(self, method: str, params: list):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read())
        except urllib.error.URLError as exc:
            raise JsonRpcError(f"{method} transport error: {exc}") from exc
        if "error" in payload:
            raise JsonRpcError(f"{method} failed: {payload['error']}")
        return payload["result"]

    def chain_id(self) -> int:
        return int(self._request("eth_chainId", []), 16)

    def block_timestamp(self, tag: str = "latest") -> int:
        blk = self._request("eth_getBlockByNumber", [tag, False])
        return int(blk["timestamp"], 16)

    def nonce(self, address: str) -> int:
        return int(self._request("eth_getTransactionCount", [address, "pending"]), 16)

    def gas_price(self) -> int:
        return int(self._request("eth_gasPrice", []), 16)

    def call(self, to: str, data: bytes) -> bytes:
        """eth_call a view function; returns the raw return data."""
        hexdata = "0x" + data.hex()
        result = self._request("eth_call", [{"to": to, "data": hexdata}, "latest"])
        return bytes.fromhex(result.removeprefix("0x"))

    def set_balance(self, address: str, wei: int) -> None:
        """anvil_setBalance: fund a stand-in key's gas without routing a value transfer through
        another account. A lab-only cheat code (never available on a real chain)."""
        self._request("anvil_setBalance", [address, hex(wei)])

    def send_raw_transaction(self, raw: bytes) -> str:
        return self._request("eth_sendRawTransaction", ["0x" + raw.hex()])

    def wait_for_receipt(self, tx_hash: str, timeout: float = 20.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            receipt = self._request("eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                return receipt
            time.sleep(0.05)
        raise TimeoutError(f"no receipt for {tx_hash} within {timeout}s")


def selector(signature: str) -> bytes:
    """4-byte function selector, e.g. selector('approve(address,uint256)')."""
    return keccak(text=signature)[:4]


def encode_call(signature: str, types: list[str], values: list) -> bytes:
    body = encode(types, values) if types else b""
    return selector(signature) + body


def decode_result(types: list[str], raw: bytes):
    return decode(types, raw)


def send_tx(rpc: ChainRPC, private_key: str, to: str, data: bytes, *, value: int = 0, gas: int = 900_000) -> dict:
    """Sign and submit a transaction from `private_key`; returns a receipt-shaped dict.

    A send that reverts on anvil is still mined with `status == "0x0"`; a send the node refuses
    outright (e.g. insufficient balance) raises no exception here but synthesizes a
    `{"status": "0x0", "error": ...}` result instead, so callers check `status` uniformly.
    """
    acct = Account.from_key(private_key)
    tx = {
        "nonce": rpc.nonce(acct.address),
        "gasPrice": rpc.gas_price(),
        "gas": gas,
        "to": to,
        "value": value,
        "data": data,
        "chainId": rpc.chain_id(),
    }
    signed = Account.sign_transaction(tx, private_key)
    try:
        tx_hash = rpc.send_raw_transaction(signed.raw_transaction)
    except JsonRpcError as exc:
        return {"status": "0x0", "error": str(exc)}
    return rpc.wait_for_receipt(tx_hash)


def tx_ok(receipt: dict) -> bool:
    return receipt.get("status") in ("0x1", 1) and "error" not in receipt


# --- ERC20 / Router convenience wrappers (addresses are checksummed hex strings) -------------

def erc20_balance_of(rpc: ChainRPC, token: str, owner: str) -> int:
    data = encode_call("balanceOf(address)", ["address"], [owner])
    return decode_result(["uint256"], rpc.call(token, data))[0]


def erc20_allowance(rpc: ChainRPC, token: str, owner: str, spender: str) -> int:
    data = encode_call("allowance(address,address)", ["address", "address"], [owner, spender])
    return decode_result(["uint256"], rpc.call(token, data))[0]


def erc20_approve(rpc: ChainRPC, token: str, private_key: str, spender: str, amount: int) -> dict:
    data = encode_call("approve(address,uint256)", ["address", "uint256"], [spender, amount])
    return send_tx(rpc, private_key, token, data)


def faucet_drip(rpc: ChainRPC, faucet: str, funder_key: str, to: str) -> dict:
    data = encode_call("drip(address)", ["address"], [to])
    return send_tx(rpc, funder_key, faucet, data, gas=300_000)


def router_nonce(rpc: ChainRPC, router: str, owner: str) -> int:
    data = encode_call("nonces(address)", ["address"], [owner])
    return decode_result(["uint256"], rpc.call(router, data))[0]


_SWAP_ORDER_TYPES = ["address", "address", "address", "uint256", "uint256", "address", "uint256", "uint256"]


def router_execute_swap(rpc: ChainRPC, router: str, sender_key: str, order: dict, signature_hex: str) -> dict:
    """Submit `executeSwap((...),bytes)`; `sender_key` is any account paying gas (the relayer),
    independent of `order["owner"]`, matching the Router's trust model (any relayer may submit)."""
    tuple_values = (
        order["owner"], order["tokenIn"], order["tokenOut"],
        int(order["amountIn"]), int(order["minAmountOut"]), order["recipient"],
        int(order["nonce"]), int(order["deadline"]),
    )
    sig = bytes.fromhex(signature_hex.removeprefix("0x"))
    data = selector("executeSwap((address,address,address,uint256,uint256,address,uint256,uint256),bytes)")
    data += encode([f"({','.join(_SWAP_ORDER_TYPES)})", "bytes"], [tuple_values, sig])
    return send_tx(rpc, sender_key, router, data)
