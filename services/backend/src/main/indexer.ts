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
for (;;) {
  try {
    const r = await indexOnce({ db, client, cfg, batchSize: 2_000n });
    if (r.events || r.rolledBack) log.info({ ...r, fromBlock: String(r.fromBlock), toBlock: String(r.toBlock) }, "indexed");
    if (r.events === 0) await new Promise((res) => setTimeout(res, 1_000));
  } catch (err) {
    log.warn({ err: redactSecrets(err) }, "indexer error");
    await new Promise((res) => setTimeout(res, 2_000));
  }
}
