/** U07 end-to-end: drive the full product flow through the DApp's own client modules against a
 * live anvil + backend. The "controlled test wallet" is anvil key #1 (viem account), signing
 * EIP-712 directly (no browser wallet). Asserts the order reaches `confirmed`, the recipient's
 * tokenOut balance rises by amountOut, and an account change invalidates a pending signature. */
import assert from "node:assert/strict";
import { createPublicClient, createWalletClient, http, parseAbi, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { buildDomain, buildOrder, ORDER_TYPES, toPayload } from "../../apps/dapp/src/lib/order.js";
import { encryptOrder } from "../../apps/dapp/src/lib/envelope.js";
import { submitOrder, fetchReceiverKey } from "../../apps/dapp/src/lib/submit.js";
import { isSuccess } from "../../apps/dapp/src/lib/lifecycle.js";
import { minAmountOut } from "../../apps/dapp/src/lib/amount.js";
import { createSession } from "../../apps/dapp/src/lib/session.js";

const BACKEND = process.env.BACKEND_URL ?? "http://127.0.0.1:18080";
const RPC = process.env.RPC_URL ?? "http://127.0.0.1:8545";
const OWNER_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex;
const RECIPIENT = "0x90F79bf6EB2c4f870365E785982E1f101E93b906" as Hex; // anvil #3

const erc20 = parseAbi([
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function balanceOf(address) view returns (uint256)",
]);
const routerAbi = parseAbi(["function nonces(address) view returns (uint256)"]);

const getJson = async (u: string) => { const r = await fetch(u); if (!r.ok) throw new Error(`${u}: ${r.status}`); return r.json() as any; };

async function main() {
  const conf = await getJson(`${BACKEND}/config`);
  const rk = await fetchReceiverKey(BACKEND);
  const chain = { id: conf.chainId, name: "anvil", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [RPC] } } } as const;
  const acct = privateKeyToAccount(OWNER_PK);
  const pub = createPublicClient({ chain, transport: http(RPC) });
  const wallet = createWalletClient({ account: acct, chain, transport: http(RPC) });

  const tin = conf.tokenA, tout = conf.tokenB;
  const amountIn = 2_000_000_000_000_000_000n; // 2 LBA (18 decimals)

  const allowance = await pub.readContract({ address: tin.address, abi: erc20, functionName: "allowance", args: [acct.address, conf.router] });
  if (allowance < amountIn) {
    const h = await wallet.writeContract({ address: tin.address, abi: erc20, functionName: "approve", args: [conf.router, amountIn] });
    await pub.waitForTransactionReceipt({ hash: h });
  }

  const quote = await getJson(`${BACKEND}/quote?tokenIn=${tin.address}&amountIn=${amountIn}`);
  const minOut = minAmountOut(BigInt(quote.amountOut), 50);
  const nonce = await pub.readContract({ address: conf.router, abi: routerAbi, functionName: "nonces", args: [acct.address] });
  const block = await pub.getBlock();
  const order = buildOrder({
    owner: acct.address, tokenIn: tin.address, tokenOut: tout.address,
    amountIn: amountIn.toString(), minAmountOut: (minOut > 0n ? minOut : 1n).toString(),
    recipient: RECIPIENT, nonce: nonce.toString(), deadline: (block.timestamp + 600n).toString(),
  });
  const domain = buildDomain(conf.chainId, conf.router);
  const signature = await acct.signTypedData({ domain, types: ORDER_TYPES, primaryType: "SwapOrder", message: order });

  const balBefore = await pub.readContract({ address: tout.address, abi: erc20, functionName: "balanceOf", args: [RECIPIENT] });
  const jwe = await encryptOrder(toPayload(order, signature), rk.jwk, rk.kid);
  const res = await submitOrder(BACKEND, jwe);
  assert.ok(res.ok, `submit failed: ${JSON.stringify(res)}`);
  assert.ok(["received", "validated", "submitted"].includes(res.status), `unexpected status ${res.status}`);
  const hash = res.orderHash;

  // Idempotency: resubmitting the same order returns the same hash.
  const res2 = await submitOrder(BACKEND, jwe);
  assert.ok(res2.ok && res2.orderHash === hash, "resubmit should be idempotent");

  let status = "received";
  let txHash: string | null = null;
  for (let i = 0; i < 100; i++) {
    const o = await getJson(`${BACKEND}/orders/${hash}`);
    status = o.status;
    txHash = o.txHash ?? null;
    if (["confirmed", "reverted", "rejected", "pending_unknown"].includes(status)) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  assert.ok(isSuccess(status), `order did not confirm (status=${status})`);

  const balAfter = await pub.readContract({ address: tout.address, abi: erc20, functionName: "balanceOf", args: [RECIPIENT] });
  assert.equal(balAfter - balBefore, BigInt(quote.amountOut), "recipient tokenOut balance must rise by amountOut");

  // Account change invalidates a pending signature (UI02).
  const s = createSession();
  s.setPending(order, acct.address, conf.chainId);
  s.onAccountChange(RECIPIENT);
  assert.equal(s.getPending(), null, "account change must invalidate pending signature");

  console.log(`DAPP E2E OK — status=${status}, amountOut=${quote.amountOut}, recipient delta matches`);
  // The identifiers the surrounding script (scripts/e2e/stack.sh) re-reads through the edge and on the chain.
  console.log(`DAPP E2E order=${hash} tx=${txHash ?? "-"}`);
}

main().catch((e) => { console.error("DAPP E2E FAIL:", e.message); process.exit(1); });
