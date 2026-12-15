import { makeClient } from "../chain.js";
import { loadConfig } from "../config.js";
import { createPool } from "../db/pool.js";
import { createLogger } from "../log.js";
import { loadGasAccount } from "../relayer/gasKey.js";
import { reconcile } from "../relayer/reconcile.js";
import { viemRelayRpc } from "../relayer/rpc.js";
import { createTelemetry } from "../telemetry.js";
import { acquireSingleton, runOnce } from "../relayer/worker.js";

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
for (;;) {
  try {
    const r = await runOnce({ db, rpc, cfg, workerId, leaseMs: 30_000 });
    if (r === "wrong_chain") log.error("RPC is not the manifest chain (genesis mismatch); refusing to relay");
    else if (r !== "idle") {
      log.info({ result: r }, "relay step");
      telemetry.record({ event: "relay_step", result: r });
    }
    const changed = await reconcile({ db, rpc, cfg, client, telemetry });
    if (changed) {
      log.info({ changed }, "reconciled");
      telemetry.record({ event: "reconciled", changed });
    }
    if (r === "idle") await new Promise((res) => setTimeout(res, 500));
  } catch (err) {
    log.warn({ err: (err as Error).message }, "relay loop error");
    await new Promise((res) => setTimeout(res, 2_000));
  }
}
