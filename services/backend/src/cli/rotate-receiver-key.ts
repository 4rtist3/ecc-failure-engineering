import { loadConfig } from "../config.js";
import { migrate } from "../db/migrate.js";
import { createPool } from "../db/pool.js";
import { rotate } from "../keys/receiverKeys.js";
import { createLogger } from "../log.js";
import { redactSecrets } from "../telemetry.js";

/**
 * Operator entry point for the receiver-key rotation path (14B-111): publish a new kid and move the current one to
 * `retiring` for an overlap window, so envelopes already sealed with the old key still decrypt.
 *
 *   npm run rotate-receiver-key                          (from services/backend)
 *   RECEIVER_KEY_OVERLAP_MS=60000 npm run rotate-receiver-key
 *
 * Needs the same environment as the API (DATABASE_URL, SECRETS_DIR): the private half of the new key is written
 * to SECRETS_DIR and its row to key_metadata, so run it against the same secrets volume the API reads.
 */
const overlapMs = Number(process.env.RECEIVER_KEY_OVERLAP_MS ?? 24 * 3600 * 1000);
if (!Number.isSafeInteger(overlapMs) || overlapMs < 0) throw new Error("RECEIVER_KEY_OVERLAP_MS must be a non-negative integer");

const cfg = loadConfig();
const log = createLogger();
const db = createPool(cfg.databaseUrl);
try {
  await migrate(db); // idempotent: the table must exist even on a fresh database
  const { newKid, retiringKid } = await rotate(db, cfg.secretsDir, new Date(), overlapMs);
  log.info({ event: "receiver_key_rotated", kid: newKid, retiring_kid: retiringKid, overlap_ms: overlapMs }, "receiver key rotated");
} catch (err) {
  log.error({ err: redactSecrets(err) }, "receiver key rotation failed");
  process.exitCode = 1;
} finally {
  await db.end();
}
