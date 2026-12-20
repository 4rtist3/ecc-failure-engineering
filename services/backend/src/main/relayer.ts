import { makeClient } from "../chain.js";
import { loadConfig } from "../config.js";
import { createPool } from "../db/pool.js";
import { pruneRejectedOrders, PRUNE_AFTER_SECS } from "../db/prune.js";
import { createLogger } from "../log.js";
import { redactSecrets } from "../telemetry.js";
import { loadGasAccount } from "../relayer/gasKey.js";
import { reconcile } from "../relayer/reconcile.js";
import { viemRelayRpc } from "../relayer/rpc.js";
import { createTelemetry } from "../telemetry.js";
import { acquireSingleton, RELAYER_LOCK_ID, runOnce } from "../relayer/worker.js";

const cfg = loadConfig();
const log = createLogger();
const telemetry = createTelemetry();
const db = createPool(cfg.databaseUrl);
const lockConn = await db.connect();
if (!(await acquireSingleton(lockConn))) {
  log.error("another relayer holds the singleton lock; exiting");
  process.exit(1);
}
const client = makeClient(cfg);
const rpc = viemRelayRpc(cfg, loadGasAccount(cfg.secretsDir));
const workerId = `relayer-${process.pid}`;
// Housekeeping runs on the same loop but at most once an hour: pruning is a bulk DELETE.
const PRUNE_INTERVAL_MS = 60 * 60 * 1000;
/** Pause after a pass that moved no order (`idle`, `pending_unknown`). */
const IDLE_MS = 500;
/** Pause while the RPC serves another chain: nothing can be relayed until an operator fixes it. */
const WRONG_CHAIN_MS = 5_000;
/** The mismatch persists until it is fixed, so it is logged once a minute instead of once per pass (14B-42). */
const WRONG_CHAIN_LOG_EVERY_MS = 60_000;
/** A stuck chain call must not keep the process alive after a signal. */
const HARD_EXIT_MS = 10_000;

let stopping = false;
let wake: (() => void) | null = null;
/** Sleep that a shutdown signal can cut short. */
const sleep = (ms: number) =>
  new Promise<void>((res) => {
    const timer = setTimeout(() => {
      wake = null;
      res();
    }, ms);
    wake = () => {
      clearTimeout(timer);
      wake = null;
      res();
    };
  });
const shutdown = (signal: string) => {
  if (stopping) return;
  stopping = true;
  log.info({ signal }, "relayer shutting down");
  wake?.();
  setTimeout(() => process.exit(1), HARD_EXIT_MS).unref();
};
process.once("SIGINT", () => shutdown("SIGINT"));
process.once("SIGTERM", () => shutdown("SIGTERM"));

let nextPruneAt = 0;
let nextWrongChainLogAt = 0;
while (!stopping) {
  try {
    const r = await runOnce({ db, rpc, cfg, workerId, leaseMs: 30_000 });
    if (r === "wrong_chain") {
      if (Date.now() >= nextWrongChainLogAt) {
        log.error("RPC is not the manifest chain (genesis mismatch); refusing to relay");
        nextWrongChainLogAt = Date.now() + WRONG_CHAIN_LOG_EVERY_MS;
      }
    } else if (r !== "idle") {
      log.info({ result: r }, "relay step");
      telemetry.record({ event: "relay_step", result: r });
    }
    const changed = await reconcile({ db, rpc, cfg, client, telemetry });
    if (changed) {
      log.info({ changed }, "reconciled");
      telemetry.record({ event: "reconciled", changed });
    }
    if (Date.now() >= nextPruneAt) {
      nextPruneAt = Date.now() + PRUNE_INTERVAL_MS;
      const pruned = await pruneRejectedOrders(db, { olderThanSecs: PRUNE_AFTER_SECS });
      if (pruned) {
        log.info({ pruned }, "pruned rejected orders");
        telemetry.record({ event: "orders_pruned", pruned });
      }
    }
    // Every pass that did not relay an order must pause: `wrong_chain` returns before the claim, so it never
    // reached the idle sleep and turned a chain outage into a hot loop (14B-42).
    if (r === "wrong_chain") await sleep(WRONG_CHAIN_MS);
    else if (r !== "submitted" && r !== "rejected") await sleep(IDLE_MS);
  } catch (err) {
    log.warn({ err: redactSecrets(err) }, "relay loop error");
    if (!stopping) await sleep(2_000);
  }
}
// The singleton lock is session-level: returning the client to the pool keeps the session (and the lock) alive, so
// unlock explicitly before the pool ends — otherwise only the connection closing releases it.
await lockConn.query("SELECT pg_advisory_unlock($1)", [RELAYER_LOCK_ID]).catch(() => {});
lockConn.release();
await db.end();
process.exit(0);
