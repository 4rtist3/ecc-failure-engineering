/** Regression tests for the M3 final review (I1-I7). Runs after indexer.test (alphabetical) and resets the chain itself. */
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { ContractFunctionRevertedError, createWalletClient, http, parseAbi } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { labChain, makeClient, routerAbi } from "../src/chain.js";
import { loadConfig, REPO_ROOT, type AppConfig } from "../src/config.js";
import { indexOnce } from "../src/indexer/scan.js";
import { ensureActiveReceiverKey, generateReceiverKey, resolveDecryptionKey, rotate } from "../src/keys/receiverKeys.js";
import { submitOrder } from "../src/orders/service.js";
import { reconcile } from "../src/relayer/reconcile.js";
import { classifySimulationError, faultyRpc, viemRelayRpc } from "../src/relayer/rpc.js";
import { runOnce } from "../src/relayer/worker.js";
import { backendFixture } from "./helpers/backend.js";
import { approveRouter, makeOrder, OTHER_PK, RELAYER_PK, seal } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
  await approveRouter(fx.cfg);
  await approveRouter(fx.cfg, OTHER_PK);
  // account #3 is not seeded: give it lab tokens from the faucet
  const w = createWalletClient({ account: privateKeyToAccount(OTHER_PK), chain: labChain(fx.cfg), transport: http(fx.cfg.rpcUrl) });
  const h = await w.writeContract({ address: fx.cfg.faucet, abi: parseAbi(["function drip(address)"]), functionName: "drip", args: [w.account.address] });
  await fx.client.waitForTransactionReceipt({ hash: h });
});
afterEach(async () => {
  await fx.db.close();
});
const wdeps = (over: object = {}) => ({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, workerId: "w1", leaseMs: 60_000, ...over });
const rdeps = (over: object = {}) => ({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, ...over });

describe("M3 review fixes", () => {
  test("I1_rate_limit_not_bypassed_by_query_string", async () => {
    const app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool, rateLimit: { capacity: 1, windowMs: 60_000 } });
    const codes = [];
    for (const url of ["/orders", "/orders?x=1", "/orders?x=2"]) {
      codes.push((await app.inject({ method: "POST", url, payload: { jwe: "a.b.c.d.e" } })).statusCode);
    }
    await app.close();
    expect(codes).toEqual([400, 429, 429]);
  });

  test("I3_gas_nonce_not_reused_after_dropped_tx_and_both_settle", async () => {
    const a = await fx.submit();
    expect(await runOnce(wdeps({ rpc: faultyRpc(fx.rpc, { sendDrops: true }) }))).toBe("submitted");
    const b = await fx.submit({}, OTHER_PK);
    expect(await runOnce(wdeps())).toBe("submitted");
    const nonces = (await fx.db.pool.query("SELECT gas_nonce::int AS n FROM transaction_attempts ORDER BY id")).rows.map((r) => r.n);
    expect(nonces[1]).toBe(nonces[0] + 1);
    await reconcile(rdeps());
    await reconcile(rdeps());
    expect((await fx.order(a.orderHash)).status).toBe("confirmed");
    expect((await fx.order(b.orderHash)).status).toBe("confirmed");
  });

  test("I3_dropped_tx_whose_nonce_was_consumed_is_rejected_not_stuck", async () => {
    const a = await fx.submit();
    expect(await runOnce(wdeps({ rpc: faultyRpc(fx.rpc, { sendDrops: true }) }))).toBe("submitted");
    // someone else uses the relayer's gas nonce (e.g. an operator tx)
    const wallet = createWalletClient({ account: privateKeyToAccount(RELAYER_PK), chain: labChain(fx.cfg), transport: http(fx.cfg.rpcUrl) });
    const h = await wallet.sendTransaction({ to: wallet.account.address, value: 0n });
    await fx.client.waitForTransactionReceipt({ hash: h });
    await reconcile(rdeps());
    const row = await fx.order(a.orderHash);
    expect(row.status).toBe("rejected");
    expect(row.reason).toMatch(/dropped/);
  });

  test("I4_undecodable_revert_is_a_rejection_not_an_rpc_error", () => {
    const err = new ContractFunctionRevertedError({ abi: routerAbi, data: "0x", functionName: "executeSwap" });
    expect(classifySimulationError(err)).toEqual({ ok: false, reason: "reverted" });
    expect(classifySimulationError(new Error("socket hang up"))).toBeNull();
  });

  test("I4_retries_are_bounded", async () => {
    const a = await fx.submit();
    await fx.db.pool.query("UPDATE relay_jobs SET state = 'leased', retries = 5, lease_expires_at = now() - interval '1 second'");
    expect(await runOnce(wdeps())).toBe("rejected");
    const row = await fx.order(a.orderHash);
    expect(row.status).toBe("rejected");
    expect(row.reason).toMatch(/retries/);
  });

  test("I4_retry_cap_hands_an_order_with_a_signed_attempt_to_reconcile", async () => {
    // The cap counts expired leases, not transactions. An order whose attempt is already signed must
    // never be called `rejected` by it: that transaction may still land, and it still holds a gas nonce.
    const a = await fx.submit();
    await expect(runOnce(wdeps({ crashAt: "after_persist" }))).rejects.toThrow(/injected crash/);
    await fx.db.pool.query("UPDATE relay_jobs SET state = 'leased', retries = 5, lease_expires_at = now() - interval '1 second'");
    expect(await runOnce(wdeps({ workerId: "w2" }))).toBe("pending_unknown");
    const row = await fx.order(a.orderHash);
    expect(row.status).toBe("pending_unknown");
    expect(row.reason).toMatch(/signed attempt/);
    await reconcile(rdeps());
    expect((await fx.order(a.orderHash)).status).toBe("confirmed");
  });

  test("I5_resubmit_revalidates_order_stuck_in_received", async () => {
    const o = await makeOrder(fx.cfg);
    const broken = { ...fx.client, getBlock: () => Promise.reject(new Error("rpc down")) } as any;
    const r1 = await submitOrder({ cfg: fx.cfg, db: fx.db.pool, client: broken }, await seal(o.payload, fx.jwk, fx.kid));
    expect(r1).toMatchObject({ status: 202, orderStatus: "received" });
    const r2 = await submitOrder({ cfg: fx.cfg, db: fx.db.pool, client: fx.client }, await seal(o.payload, fx.jwk, fx.kid));
    expect(r2).toMatchObject({ status: 202, orderStatus: "validated" });
    expect((await fx.db.pool.query("SELECT count(*)::int AS n FROM relay_jobs")).rows[0].n).toBe(1);
  });

  test("I7_expired_active_key_is_retired_and_replaced_on_startup", async () => {
    const T0 = new Date("2026-01-01T00:00:00Z");
    const later = new Date(T0.getTime() + 31 * 24 * 3600 * 1000);
    await fx.db.pool.query("DELETE FROM key_metadata");
    const { kid: old } = await generateReceiverKey(fx.db.pool, fx.cfg.secretsDir, T0);
    const { kid } = await ensureActiveReceiverKey(fx.db.pool, fx.cfg.secretsDir, later);
    expect(kid).not.toBe(old);
    const st = (await fx.db.pool.query("SELECT kid, status FROM key_metadata ORDER BY valid_from")).rows;
    expect(st).toEqual([{ kid: old, status: "retired" }, { kid, status: "active" }]);
    expect((await ensureActiveReceiverKey(fx.db.pool, fx.cfg.secretsDir, later)).kid).toBe(kid);
  });

  test("I7_rotate_does_not_revive_an_expired_key", async () => {
    const T0 = new Date("2026-01-01T00:00:00Z");
    const later = new Date(T0.getTime() + 31 * 24 * 3600 * 1000);
    await fx.db.pool.query("DELETE FROM key_metadata");
    const { kid: old } = await generateReceiverKey(fx.db.pool, fx.cfg.secretsDir, T0);
    await rotate(fx.db.pool, fx.cfg.secretsDir, later, 60_000);
    expect(await resolveDecryptionKey(fx.db.pool, fx.cfg.secretsDir, old, later)).toBeNull();
  });

  test("I6_reindexed_canonical_events_are_not_left_orphaned", async () => {
    const a = await fx.submit();
    await runOnce(wdeps());
    const snap = await fx.client.request({ method: "evm_snapshot" as any, params: [] as any });
    await fx.client.request({ method: "evm_mine" as any, params: [] as any });
    await indexOnce({ db: fx.db.pool, client: fx.client, cfg: fx.cfg, batchSize: 1000n });
    await fx.client.request({ method: "evm_revert" as any, params: [snap] as any });
    await fx.client.request({ method: "evm_increaseTime" as any, params: [7] as any });
    await fx.client.request({ method: "evm_mine" as any, params: [] as any }); // same height, different hash
    const r = await indexOnce({ db: fx.db.pool, client: fx.client, cfg: fx.cfg, batchSize: 1000n });
    expect(r.rolledBack).toBe(true);
    expect((await fx.db.pool.query("SELECT count(*)::int AS n FROM chain_events WHERE orphaned")).rows[0].n).toBe(0);
    expect((await fx.order(a.orderHash)).status).toBe("confirmed");
  });

  // Last: resets the shared chain.
  test("I2_old_transactions_are_never_replayed_on_a_reset_chain", async () => {
    const o = await fx.submit();
    await runOnce(wdeps());
    await reconcile(rdeps()); // confirmed by receipt, before the indexer ran
    const oldTx = (await fx.order(o.orderHash)).txHash;
    execFileSync("bash", [join(REPO_ROOT, "scripts/chain/reset.sh")], { stdio: "ignore" });
    // a relayer still holding the old config must refuse to act on the new chain
    expect(await reconcile(rdeps({ rpc: viemRelayRpc(fx.cfg, privateKeyToAccount(RELAYER_PK)) }))).toBe(0);
    const cfg2: AppConfig = { ...loadConfig(), secretsDir: fx.cfg.secretsDir };
    const client2 = makeClient(cfg2);
    const rpc2 = viemRelayRpc(cfg2, privateKeyToAccount(RELAYER_PK));
    await fx.db.pool.query("UPDATE orders SET status = 'pending_unknown'"); // worst case: status survived the reset
    await reconcile({ db: fx.db.pool, rpc: rpc2, cfg: cfg2 });
    expect(await client2.getTransaction({ hash: oldTx }).catch(() => null)).toBeNull();
    const owner = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d").address;
    expect(await client2.readContract({ address: cfg2.router, abi: routerAbi, functionName: "nonces", args: [owner] })).toBe(0n);
    const row = await fx.order(o.orderHash);
    expect(row.status).toBe("rejected");
    expect(row.reason).toMatch(/chain_reset/);
  });
});
