import { buildApp } from "../api/app.js";
import { makeClient } from "../chain.js";
import { loadConfig } from "../config.js";
import { migrate } from "../db/migrate.js";
import { createPool } from "../db/pool.js";
import { activeReceiverKey, generateReceiverKey } from "../keys/receiverKeys.js";
import { createLogger } from "../log.js";

const cfg = loadConfig();
const db = createPool(cfg.databaseUrl);
await migrate(db);
if (!(await activeReceiverKey(db, new Date()))) await generateReceiverKey(db, cfg.secretsDir, new Date());
const app = buildApp({ cfg, client: makeClient(cfg), db, logger: createLogger() });
await app.listen({ host: "127.0.0.1", port: Number(process.env.PORT ?? 8080) });
