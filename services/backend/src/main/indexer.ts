import { makeClient } from "../chain.js";
import { loadConfig } from "../config.js";
import { createPool } from "../db/pool.js";
import { indexOnce } from "../indexer/scan.js";
import { createLogger } from "../log.js";
import { redactSecrets } from "../telemetry.js";

const cfg = loadConfig();
const log = createLogger();
const db = createPool(cfg.databaseUrl);
const client = makeClient(cfg);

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
  log.info({ signal }, "indexer shutting down");
  wake?.();
  setTimeout(() => process.exit(1), HARD_EXIT_MS).unref();
};
process.once("SIGINT", () => shutdown("SIGINT"));
process.once("SIGTERM", () => shutdown("SIGTERM"));

while (!stopping) {
  try {
    const r = await indexOnce({ db, client, cfg, batchSize: 2_000n });
    if (r.events || r.rolledBack) log.info({ ...r, fromBlock: String(r.fromBlock), toBlock: String(r.toBlock) }, "indexed");
    if (r.events === 0 && !stopping) await sleep(1_000);
  } catch (err) {
    log.warn({ err: redactSecrets(err) }, "indexer error");
    if (!stopping) await sleep(2_000);
  }
}
await db.end();
process.exit(0);
