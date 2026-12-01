// Sinh golden vector EIP-712 SwapOrder. Chạy một lần, commit file JSON; test không sinh lại.
// Khóa là khóa mặc định CÔNG KHAI của anvil (#0, #1) — chỉ dùng cho lab.
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { hashTypedData, parseSignature, serializeSignature, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ANVIL0 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const domain = {
  name: "ECCLabSwapRouter",
  version: "1",
  chainId: 31337,
  verifyingContract: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
} as const;
const types = {
  SwapOrder: [
    { name: "owner", type: "address" },
    { name: "tokenIn", type: "address" },
    { name: "tokenOut", type: "address" },
    { name: "amountIn", type: "uint256" },
    { name: "minAmountOut", type: "uint256" },
    { name: "recipient", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
} as const;

const TOKEN_A = "0x1111111111111111111111111111111111111111";
const TOKEN_B = "0x2222222222222222222222222222222222222222";
const MAX = (1n << 256n) - 1n;

type Order = {
  owner: Hex; tokenIn: Hex; tokenOut: Hex; amountIn: bigint; minAmountOut: bigint;
  recipient: Hex; nonce: bigint; deadline: bigint;
};
const toJson = (o: Order) =>
  Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v]));

async function signed(key: Hex, partial: Omit<Order, "owner">) {
  const acct = privateKeyToAccount(key);
  const order: Order = { owner: acct.address, ...partial };
  const message = order;
  const signature = await acct.signTypedData({ domain, types, primaryType: "SwapOrder", message });
  const digest = hashTypedData({ domain, types, primaryType: "SwapOrder", message });
  return { order, signer: acct.address, signature, digest };
}

const a1 = privateKeyToAccount(ANVIL1).address;
const base = await signed(ANVIL0, {
  tokenIn: TOKEN_A, tokenOut: TOKEN_B, amountIn: 1000n, minAmountOut: 990n,
  recipient: a1, nonce: 0n, deadline: 1893456000n,
});
const maxAmount = await signed(ANVIL0, {
  tokenIn: TOKEN_A, tokenOut: TOKEN_B, amountIn: MAX, minAmountOut: 1n,
  recipient: a1, nonce: 1n, deadline: 1893456000n,
});
const other = await signed(ANVIL1, {
  tokenIn: TOKEN_B, tokenOut: TOKEN_A, amountIn: 5n * 10n ** 18n, minAmountOut: 0n,
  recipient: a1, nonce: 0n, deadline: 1893456000n,
});

const p = parseSignature(base.signature);
const highS = serializeSignature({
  r: p.r,
  s: `0x${(N - BigInt(p.s)).toString(16).padStart(64, "0")}`,
  yParity: p.yParity === 0 ? 1 : 0,
});

const tamperedOrder = { ...base.order, recipient: privateKeyToAccount(ANVIL0).address };
const tamperedDigest = hashTypedData({ domain, types, primaryType: "SwapOrder", message: tamperedOrder });

const out = {
  description: "EIP-712 SwapOrder golden vectors. Keys are anvil's public default dev keys.",
  domain,
  types,
  cases: [
    { id: "valid_basic", order: toJson(base.order), signer: base.signer, digest: base.digest, signature: base.signature, expect: "valid" },
    { id: "valid_max_amount", order: toJson(maxAmount.order), signer: maxAmount.signer, digest: maxAmount.digest, signature: maxAmount.signature, expect: "valid" },
    { id: "valid_other_signer", order: toJson(other.order), signer: other.signer, digest: other.digest, signature: other.signature, expect: "valid" },
    { id: "high_s", order: toJson(base.order), signer: base.signer, digest: base.digest, signature: highS, expect: "reject_high_s" },
    { id: "tampered_recipient", order: toJson(tamperedOrder), signer: base.signer, digest: tamperedDigest, signature: base.signature, expect: "signer_mismatch" },
  ],
};
writeFileSync(join(import.meta.dirname, "..", "eip712-swap-order.json"), JSON.stringify(out, null, 2) + "\n");
console.log(`wrote ${out.cases.length} cases`);
