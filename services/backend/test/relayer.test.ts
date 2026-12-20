import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { acquireSingleton, runOnce } from "../src/relayer/worker.js";
import { backendFixture } from "./helpers/backend.js";
import { approveRouter, dripFromFaucet, OTHER_PK } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
  await approveRouter(fx.cfg);
});
afterEach(async () => {
  await fx.db.close();
});
const deps = (over: object = {}) => ({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, workerId: "w1", leaseMs: 60_000, ...over });
const attempts = async () => (await fx.db.pool.query("SELECT tx_hash, gas_nonce::int, raw_tx, status FROM transaction_attempts ORDER BY id")).rows;

describe("relay worker", () => {
  test("happy_path_submits_and_mines", async () => {
    const o = await fx.submit();
    expect(await runOnce(deps())).toBe("submitted");
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("submitted");
    expect(row.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    const receipt = await fx.client.getTransactionReceipt({ hash: row.txHash });
    expect(receipt.status).toBe("success");
    expect(await runOnce(deps())).toBe("idle");
  });

  test("simulation_revert_rejects_without_broadcast", async () => {
    // The premise is "this account has no allowance", not "no earlier file granted one": vitest orders the
    // files by its results cache (node_modules/.vite), and faults-live's CLI submit approves the Router for
    // account #3 whenever it runs after the last chain reset. So the state is set here — a faucet drip for
    // the balance, then an explicit zero allowance, which is what the simulation has to trip over
    // (OpenZeppelin checks the allowance before the balance).
    await dripFromFaucet(fx.cfg, OTHER_PK);
    await approveRouter(fx.cfg, OTHER_PK, 0n);
    const o = await fx.submit({}, OTHER_PK);
    expect(await runOnce(deps())).toBe("rejected");
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("rejected");
    expect(row.reason).toMatch(/ERC20InsufficientAllowance/);
    expect(await attempts()).toHaveLength(0);
  });

  test("OPS01_kill_before_claim", async () => {
    const o = await fx.submit();
    // a worker that dies before claiming leaves nothing behind: the job is still queued
    const j = await fx.db.pool.query("SELECT state FROM relay_jobs");
    expect(j.rows[0].state).toBe("queued");
    expect(await runOnce(deps())).toBe("submitted");
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
  });

  test("OPS02_kill_after_claim_before_persist", async () => {
    const o = await fx.submit();
    await expect(runOnce(deps({ crashAt: "after_claim" }))).rejects.toThrow(/injected crash/);
    expect(await attempts()).toHaveLength(0);
    expect(await runOnce(deps({ workerId: "w2" }))).toBe("idle"); // lease still held
    await fx.db.pool.query("UPDATE relay_jobs SET lease_expires_at = now() - interval '1 second'");
    expect(await runOnce(deps({ workerId: "w2" }))).toBe("submitted");
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
  });

  test("OPS03_kill_after_persist_before_broadcast", async () => {
    const o = await fx.submit();
    await expect(runOnce(deps({ crashAt: "after_persist" }))).rejects.toThrow(/injected crash/);
    const [a] = await attempts();
    expect(a.status).toBe("signed");
    expect(await fx.client.getTransaction({ hash: a.tx_hash }).catch(() => null)).toBeNull();
    await fx.db.pool.query("UPDATE relay_jobs SET lease_expires_at = now() - interval '1 second'");
    expect(await runOnce(deps({ workerId: "w2" }))).toBe("submitted");
    const all = await attempts();
    expect(all).toHaveLength(1);
    expect(all[0].tx_hash).toBe(a.tx_hash);
    expect((await fx.order(o.orderHash)).txHash).toBe(a.tx_hash);
  });

  test("OPS03b_kill_between_the_two_persist_writes_leaves_neither", async () => {
    const o = await fx.submit();
    // The attempt INSERT and the orders.tx_hash UPDATE are one transaction: dying between them rolls
    // BOTH back, so no half-persisted attempt can be picked up by the next worker.
    await expect(runOnce(deps({ crashAt: "mid_persist" }))).rejects.toThrow(/injected crash/);
    expect(await attempts()).toHaveLength(0);
    expect((await fx.order(o.orderHash)).txHash).toBeNull();
    await fx.db.pool.query("UPDATE relay_jobs SET lease_expires_at = now() - interval '1 second'");
    expect(await runOnce(deps({ workerId: "w2" }))).toBe("submitted");
    const all = await attempts();
    expect(all).toHaveLength(1);
    expect((await fx.order(o.orderHash)).txHash).toBe(all[0].tx_hash);
    expect((await fx.order(o.orderHash)).status).toBe("submitted");
  });

  test("OPS10_second_relayer_cannot_acquire_lock", async () => {
    const c1 = await fx.db.pool.connect();
    const c2 = await fx.db.pool.connect();
    try {
      expect(await acquireSingleton(c1)).toBe(true);
      expect(await acquireSingleton(c2)).toBe(false);
    } finally {
      c1.release();
      c2.release();
    }
  });
});
