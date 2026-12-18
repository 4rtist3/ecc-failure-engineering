import { createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { erc20Abi, labChain } from "../src/chain.js";
import { MAX_REBROADCASTS, reconcile } from "../src/relayer/reconcile.js";
import { faultyRpc } from "../src/relayer/rpc.js";
import { runOnce } from "../src/relayer/worker.js";
import { backendFixture } from "./helpers/backend.js";
import { approveRouter, OWNER_PK } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
  await approveRouter(fx.cfg);
});
afterEach(async () => {
  await fx.db.close();
});
const deps = (rpc = fx.rpc) => ({ db: fx.db.pool, rpc, cfg: fx.cfg, workerId: "w1", leaseMs: 60_000 });
const ordersCount = async () => (await fx.db.pool.query("SELECT count(*)::int AS n FROM orders")).rows[0].n;

describe("reconcile", () => {
  test("OPS04_response_lost_after_broadcast", async () => {
    const o = await fx.submit();
    expect(await runOnce(deps(faultyRpc(fx.rpc, { sendThenThrow: true })))).toBe("pending_unknown");
    expect((await fx.order(o.orderHash)).status).toBe("pending_unknown");
    await reconcile(deps());
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("confirmed");
    expect(BigInt(row.amountOut)).toBeGreaterThan(0n);
    expect(await ordersCount()).toBe(1);
    const n = await fx.db.pool.query("SELECT count(*)::int AS n FROM transaction_attempts");
    expect(n.rows[0].n).toBe(1);
  });

  test("OPS05_rpc_down_while_polling", async () => {
    const o = await fx.submit();
    await runOnce(deps());
    await reconcile(deps(faultyRpc(fx.rpc, { readsThrow: true })));
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
    await reconcile(deps());
    expect((await fx.order(o.orderHash)).status).toBe("confirmed");
  });

  test("OPS06_receipt_failure_reverted", async () => {
    const o = await fx.submit();
    // simulate succeeds, then the owner revokes the allowance before the relay tx is mined
    await fx.client.request({ method: "evm_setAutomine" as any, params: [false] as any });
    try {
      const wallet = createWalletClient({ account: privateKeyToAccount(OWNER_PK), chain: labChain(fx.cfg), transport: http(fx.cfg.rpcUrl) });
      expect(await runOnce(deps())).toBe("submitted");
      await wallet.writeContract({ address: fx.cfg.tokenA.address, abi: erc20Abi, functionName: "approve", args: [fx.cfg.router, 0n], gasPrice: 10n ** 12n });
      await fx.client.request({ method: "evm_mine" as any, params: [] as any });
    } finally {
      await fx.client.request({ method: "evm_setAutomine" as any, params: [true] as any });
    }
    await reconcile(deps());
    expect((await fx.order(o.orderHash)).status).toBe("reverted");
  });

  test("M4_lost_tx_is_replaced_by_a_fee_bumped_attempt", async () => {
    const o = await fx.submit();
    expect(await runOnce(deps(faultyRpc(fx.rpc, { sendDrops: true })))).toBe("submitted");
    const before = await fx.order(o.orderHash);
    expect(await fx.client.getTransaction({ hash: before.txHash }).catch(() => null)).toBeNull();
    const first = (await fx.db.pool.query("SELECT id::int, gas_nonce::int, gas_price::text FROM transaction_attempts ORDER BY id")).rows;
    expect(first).toHaveLength(1);

    await reconcile(deps());
    const after = await fx.order(o.orderHash);
    expect(after.status).toBe("confirmed");
    expect(after.txHash).not.toBe(before.txHash); // a replacement, not the same raw tx again
    const rows = (await fx.db.pool.query("SELECT id::int, tx_hash, replaces_id::int, rebroadcasts::int, gas_nonce::int, gas_price::text FROM transaction_attempts ORDER BY id")).rows;
    expect(rows).toHaveLength(2);
    expect(rows[1].replaces_id).toBe(rows[0].id);
    expect(rows[1].rebroadcasts).toBe(1);
    expect(rows[1].gas_nonce).toBe(first[0].gas_nonce); // same gas nonce, higher fee
    expect(BigInt(rows[1].gas_price)).toBeGreaterThan(BigInt(first[0].gas_price));
    expect(rows[1].tx_hash).toBe(after.txHash);
  });

  test("M4_rebroadcasts_are_capped_then_the_order_is_rejected", async () => {
    const o = await fx.submit();
    expect(await runOnce(deps(faultyRpc(fx.rpc, { sendDrops: true })))).toBe("submitted");
    const drop = deps(faultyRpc(fx.rpc, { sendDrops: true })); // every replacement is "sent" but lost again

    for (let i = 0; i < MAX_REBROADCASTS; i++) await reconcile(drop);
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
    const attempts = (await fx.db.pool.query("SELECT id::int, replaces_id::int, rebroadcasts::int, gas_price::text FROM transaction_attempts ORDER BY id")).rows;
    expect(attempts).toHaveLength(1 + MAX_REBROADCASTS);
    expect(attempts.map((a) => a.rebroadcasts)).toEqual([0, 1, 2, 3]);
    expect(attempts.slice(1).every((a, i) => a.replaces_id === attempts[i].id)).toBe(true);
    for (let i = 1; i < attempts.length; i++) expect(BigInt(attempts[i].gas_price)).toBeGreaterThan(BigInt(attempts[i - 1].gas_price));

    // the cap is reached: the order is given up instead of being re-sent forever
    expect(await reconcile(drop)).toBe(1);
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("rejected");
    expect(row.reason).toMatch(/rebroadcast/);
    expect(row.reason).toMatch(/sign a new order/);
    expect((await fx.db.pool.query("SELECT count(*)::int AS n FROM transaction_attempts")).rows[0].n).toBe(1 + MAX_REBROADCASTS);
  });
});
