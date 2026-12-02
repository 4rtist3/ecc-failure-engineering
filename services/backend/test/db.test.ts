import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { migrate } from "../src/db/migrate.js";
import { getOrderByHash, insertOrder, transition, type NewOrder } from "../src/db/orders.js";
import { claim, enqueue } from "../src/db/jobs.js";
import { freshDb, type TestDb } from "./helpers/db.js";

const ROUTER = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
const order = (hash: string, nonce = "0"): NewOrder => ({
  chainId: 31337,
  router: ROUTER,
  orderHash: hash,
  owner: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
  orderNonce: nonce,
  payload: { order: { nonce }, signature: "0x" },
});
const H1 = `0x${"11".repeat(32)}`;
const H2 = `0x${"22".repeat(32)}`;

let db: TestDb;
beforeEach(async () => {
  db = await freshDb();
});
afterEach(async () => {
  await db.close();
});

describe("db", () => {
  test("migrate_is_idempotent", async () => {
    await migrate(db.pool);
    const r = await db.pool.query("SELECT count(*)::int AS n FROM schema_migrations");
    const files = (await import("node:fs")).readdirSync(new URL("../../../db/migrations/", import.meta.url)).filter((f) => f.endsWith(".sql"));
    expect(r.rows[0].n).toBe(files.length);
  });

  test("insert_same_hash_twice_returns_existing", async () => {
    const a = await insertOrder(db.pool, order(H1));
    const b = await insertOrder(db.pool, order(H1));
    expect(a.inserted).toBe(true);
    expect(b.inserted).toBe(false);
    expect(b.id).toBe(a.id);
    expect(b.status).toBe("received");
  });

  test("status_check_rejects_unknown", async () => {
    const a = await insertOrder(db.pool, order(H1));
    await expect(db.pool.query("UPDATE orders SET status = 'won' WHERE id = $1", [a.id])).rejects.toThrow();
  });

  test("transition_only_from_allowed", async () => {
    const a = await insertOrder(db.pool, order(H1));
    expect(await transition(db.pool, a.id, ["validated"], "submitted")).toBe(false);
    expect(await transition(db.pool, a.id, ["received"], "validated")).toBe(true);
    expect(await transition(db.pool, a.id, ["received"], "rejected", "x")).toBe(false);
    const o = await getOrderByHash(db.pool, 31337, ROUTER, H1);
    expect(o?.status).toBe("validated");
  });

  test("one_active_job_per_order", async () => {
    const a = await insertOrder(db.pool, order(H1));
    await enqueue(db.pool, a.id);
    await enqueue(db.pool, a.id);
    const r = await db.pool.query("SELECT count(*)::int AS n FROM relay_jobs WHERE order_id = $1", [a.id]);
    expect(r.rows[0].n).toBe(1);
  });

  test("claim_skips_locked_and_respects_lease", async () => {
    const a = await insertOrder(db.pool, order(H1));
    const b = await insertOrder(db.pool, order(H2, "1"));
    await enqueue(db.pool, a.id);
    await enqueue(db.pool, b.id);
    const [j1, j2] = await Promise.all([claim(db.pool, "w1", 60_000), claim(db.pool, "w2", 60_000)]);
    expect(j1 && j2).toBeTruthy();
    expect(j1!.id).not.toBe(j2!.id);
    expect(await claim(db.pool, "w3", 60_000)).toBeNull();
    await db.pool.query("UPDATE relay_jobs SET lease_expires_at = now() - interval '1 second' WHERE id = $1", [j1!.id]);
    const again = await claim(db.pool, "w3", 60_000);
    expect(again?.id).toBe(j1!.id);
    expect(again?.leaseOwner).toBe("w3");
  });

  test("chain_events_dedupe", async () => {
    const q = `INSERT INTO chain_events (chain_id, block_number, block_hash, tx_hash, log_index, payload)
               VALUES (31337, 1, $1, $2, 0, '{}') ON CONFLICT DO NOTHING`;
    await db.pool.query(q, [H1, H2]);
    await db.pool.query(q, [H1, H2]);
    const r = await db.pool.query("SELECT count(*)::int AS n FROM chain_events");
    expect(r.rows[0].n).toBe(1);
  });
});
