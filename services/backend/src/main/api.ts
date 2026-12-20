import { buildApp } from "../api/app.js";
import { makeClient } from "../chain.js";
import { loadConfig } from "../config.js";
import { migrate } from "../db/migrate.js";
import { createPool } from "../db/pool.js";
import { PgChallengeStore } from "../auth/challenge.js";
import { jwtCanonicalSignature } from "../faults.js";
import { loadOrCreateJwtKeyring } from "../keys/jwtKeys.js";
import { ensureActiveReceiverKey } from "../keys/receiverKeys.js";
import { createLogger } from "../log.js";
import { createTelemetry } from "../telemetry.js";

const cfg = loadConfig();
const db = createPool(cfg.databaseUrl);
const logger = createLogger();
await migrate(db);
// The published receiver key must be decryptable: a database row that outlived its private half is retired here
// (see ensureActiveReceiverKey) and the event is logged instead of silently serving an unusable key.
await ensureActiveReceiverKey(db, cfg.secretsDir, new Date(), (obj, msg) => logger.warn(obj, msg));
const auth = {
  ring: loadOrCreateJwtKeyring(cfg.secretsDir),
  policy: { canonicalSignature: jwtCanonicalSignature(cfg.faults) },
  now: () => new Date(),
  store: new PgChallengeStore(db),
};
const app = buildApp({ cfg, client: makeClient(cfg), db, logger, telemetry: createTelemetry(), auth });
// Loopback by default (host processes). The compose backend sets API_HOST=0.0.0.0 so nginx/relayer on the
// app/rpc networks can reach it; nothing is published except through the edge.
await app.listen({ host: process.env.API_HOST ?? "127.0.0.1", port: Number(process.env.PORT ?? 8080) });
