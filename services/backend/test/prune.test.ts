import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { PRUNE_AFTER_SECS, pruneRejectedOrders } from "../src/db/prune.js";
import { submitOrder } from "../src/orders/service.js";
import { backendFixture } from "./helpers/backend.js";
import { ACCOUNT4_PK, approveRouter, makeOrder, OTHER_PK, OWNER_PK, seal } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
  await approveRouter(fx.cfg);
});
afterEach(async () => {
  await fx.db.close();
});
const n = async (table: string) => (await fx.db.pool.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n;
/**
 * Distinct amounts ⇒ distinct orderHash, and one owner per order: only one live order may hold an order nonce at a
 * time (advanceReceived rejects a second one), and every owner still sits at nonce 0 because nothing is relayed here.
 */
const OWNERS = [OWNER_PK, OTHER_PK, ACCOUNT4_PK];
const submitDistinct = (i: number) => fx.submit({ amountIn: (BigInt(i + 1) * 10n ** 18n).toString() }, OWNERS[i % OWNERS.length]);
const rejectAndAge = (hash: string, days: number) =>
  fx.db.pool.query(
    "UPDATE orders SET status = 'rejected', reason = 'test', updated_at = now() - ($2::int * interval '1 day') WHERE order_hash = $1",
    [hash.toLowerCase(), days],
  );

describe("pruneRejectedOrders (L10)", () => {
  test("deletes old rejected orders with their jobs and attempts, children first", async () => {
    const old = await submitDistinct(0);
    const fresh = await submitDistinct(1);
    await rejectAndAge(old.orderHash, 8);
    await rejectAndAge(fresh.orderHash, 1); // rejected too, but inside the retention window
    // an attempt row must not block the delete (order_id FK has no ON DELETE CASCADE)
    await fx.db.pool.query(
      `INSERT INTO transaction_attempts (order_id, chain_id, genesis_hash, tx_hash, gas_nonce, sender, raw_tx)
       SELECT id, $2, '0x00', '0x' || lpad(to_hex(id), 64, '0'), 0, '0x01', '0x02' FROM orders WHERE order_hash = $1`,
      [old.orderHash.toLowerCase(), fx.cfg.chainId],
    );
    expect(await n("orders")).toBe(2);
    expect(await n("relay_jobs")).toBe(2);
    expect(await n("transaction_attempts")).toBe(1);

    expect(await pruneRejectedOrders(fx.db.pool)).toBe(1);
    expect(await n("transaction_attempts")).toBe(0);
    expect(await n("relay_jobs")).toBe(1);
    expect(await n("orders")).toBe(1);
    expect(await fx.order(old.orderHash)).toBeUndefined();
    expect((await fx.order(fresh.orderHash)).status).toBe("rejected");
  });

  test("never touches orders that are not rejected, however old", async () => {
    const o = await submitDistinct(0);
    await fx.db.pool.query("UPDATE orders SET status = 'confirmed', updated_at = now() - interval '90 days' WHERE order_hash = $1", [o.orderHash.toLowerCase()]);
    expect(await pruneRejectedOrders(fx.db.pool)).toBe(0);
    expect((await fx.order(o.orderHash)).status).toBe("confirmed");
  });

  test("deletes at most `batch` orders per pass", async () => {
    for (let i = 0; i < 3; i++) await rejectAndAge((await submitDistinct(i)).orderHash, 30);
    expect(await n("orders")).toBe(3);
    expect(await pruneRejectedOrders(fx.db.pool, { batch: 2 })).toBe(2);
    expect(await n("orders")).toBe(1);
    expect(await pruneRejectedOrders(fx.db.pool, { batch: 2 })).toBe(1);
    expect(await n("orders")).toBe(0);
    expect(await pruneRejectedOrders(fx.db.pool, { batch: 2 })).toBe(0);
  });

  test("frees (chain, router, orderHash): the same signed order can be sent again, and is re-checked on chain", async () => {
    const o = await makeOrder(fx.cfg, { nonce: "99" }); // the Router nonce is 0 → rejected on the first pass
    const jwe = await seal(o.payload, fx.jwk, fx.kid);
    const first = await submitOrder({ cfg: fx.cfg, db: fx.db.pool, client: fx.client }, jwe);
    expect(first).toMatchObject({ status: 202, orderStatus: "rejected" });
    const hash = (first as { orderHash: string }).orderHash;
    const id1 = (await fx.order(hash)).id;

    // still rejected and inside the window: nothing is pruned, and re-sending is a no-op (409, L5)
    expect(await pruneRejectedOrders(fx.db.pool, { olderThanSecs: PRUNE_AFTER_SECS })).toBe(0);
    expect(await submitOrder({ cfg: fx.cfg, db: fx.db.pool, client: fx.client }, jwe)).toMatchObject({ status: 409, code: "ORDER_ALREADY_REJECTED" });

    await rejectAndAge(hash, 8);
    expect(await pruneRejectedOrders(fx.db.pool, { olderThanSecs: PRUNE_AFTER_SECS })).toBe(1);
    expect(await n("orders")).toBe(0);

    // the key is free again: the identical envelope is stored as a NEW order and re-checked on chain
    const again = await submitOrder({ cfg: fx.cfg, db: fx.db.pool, client: fx.client }, jwe);
    expect(again).toMatchObject({ status: 202, orderStatus: "rejected" });
    expect((again as { orderHash: string }).orderHash).toBe(hash);
    expect((await fx.order(hash)).id).not.toBe(id1);
    expect(await n("orders")).toBe(1);
  });
});
