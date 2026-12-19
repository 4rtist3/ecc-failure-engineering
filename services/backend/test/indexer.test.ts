import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { makeClient } from "../src/chain.js";
import { loadConfig, REPO_ROOT } from "../src/config.js";
import { indexOnce } from "../src/indexer/scan.js";
import { runOnce } from "../src/relayer/worker.js";
import { backendFixture } from "./helpers/backend.js";
import { approveRouter } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
  await approveRouter(fx.cfg);
});
afterEach(async () => {
  await fx.db.close();
});
const relay = () => runOnce({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, workerId: "w1", leaseMs: 60_000 });
const idx = (over: object = {}) => indexOnce({ db: fx.db.pool, client: fx.client, cfg: fx.cfg, batchSize: 1000n, ...over });
const n = async (sql: string) => (await fx.db.pool.query(sql)).rows[0].n;

describe("indexer", () => {
  test("indexes_swap_and_confirms_order", async () => {
    const o = await fx.submit();
    await relay();
    const r = await idx();
    expect(r.events).toBeGreaterThanOrEqual(1);
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("confirmed");
    expect(BigInt(row.amountOut)).toBeGreaterThan(0n);
    const cp = await fx.db.pool.query("SELECT block_number::text AS b, block_hash AS h FROM indexer_checkpoints");
    const block = await fx.client.getBlock({ blockNumber: BigInt(cp.rows[0].b) });
    expect(cp.rows[0].h).toBe(block.hash);
  });

  test("OPS07_restart_mid_batch_consistent", async () => {
    const o = await fx.submit();
    await relay();
    await expect(idx({ failAfterInsert: true })).rejects.toThrow(/injected/);
    expect(await n("SELECT count(*)::int AS n FROM chain_events")).toBe(0);
    expect(await n("SELECT count(*)::int AS n FROM indexer_checkpoints")).toBe(0);
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
    await idx();
    expect((await fx.order(o.orderHash)).status).toBe("confirmed");
  });

  test("OPS08_scan_twice_no_duplicates", async () => {
    await fx.submit();
    await relay();
    await idx();
    const first = await n("SELECT count(*)::int AS n FROM chain_events");
    await fx.db.pool.query("DELETE FROM indexer_checkpoints"); // force a rescan of the same logs
    await idx();
    expect(await n("SELECT count(*)::int AS n FROM chain_events")).toBe(first);
  });

  test("event_for_unknown_order_recorded_not_crashing", async () => {
    await fx.submit();
    await relay();
    await fx.db.pool.query("DELETE FROM relay_jobs; DELETE FROM transaction_attempts; DELETE FROM orders");
    const r = await idx();
    expect(r.events).toBeGreaterThanOrEqual(1);
    expect(await n("SELECT count(*)::int AS n FROM chain_events")).toBeGreaterThanOrEqual(1);
  });

  test("OPS09b_reorg_between_the_logs_and_the_checkpoint_writes_nothing", async () => {
    const o = await fx.submit();
    await relay();
    // The chain reorgs right after the logs were read: the same block number answers with another hash.
    // Pairing those logs with the new checkpoint hash would make the next pass accept a checkpoint that
    // does not belong to the branch the events came from.
    let blocks = 0;
    const reorging = new Proxy(fx.client, {
      get(target, prop) {
        const v = (target as any)[prop];
        if (prop !== "getBlock") return typeof v === "function" ? v.bind(target) : v;
        return async (args: any) => {
          const block = await v.call(target, args);
          return ++blocks === 2 ? { ...block, hash: `0x${"11".repeat(32)}` } : block;
        };
      },
    });
    const r = await indexOnce({ db: fx.db.pool, client: reorging, cfg: fx.cfg, batchSize: 1000n });
    expect(r.events).toBe(0);
    expect(await n("SELECT count(*)::int AS n FROM chain_events")).toBe(0);
    expect(await n("SELECT count(*)::int AS n FROM indexer_checkpoints")).toBe(0);
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
    await idx(); // the next pass, on the settled chain, indexes it
    expect((await fx.order(o.orderHash)).status).toBe("confirmed");
  });

  // Runs last in this file: it resets the shared anvil chain.
  test("OPS09_chain_reset_detected", async () => {
    const o = await fx.submit();
    await relay();
    await idx();
    expect((await fx.order(o.orderHash)).status).toBe("confirmed");
    execFileSync("bash", [join(REPO_ROOT, "scripts/chain/reset.sh")], { stdio: "ignore" });
    const cfg2 = { ...loadConfig(), secretsDir: fx.cfg.secretsDir };
    const r = await indexOnce({ db: fx.db.pool, client: makeClient(cfg2), cfg: cfg2, batchSize: 1000n });
    expect(r.rolledBack).toBe(true);
    expect(await n("SELECT count(*)::int AS n FROM chain_events WHERE NOT orphaned")).toBe(0);
    const row = await fx.order(o.orderHash);
    expect(row.status).not.toBe("confirmed");
    expect(row.reason).toMatch(/chain_reset/);
  });
});
