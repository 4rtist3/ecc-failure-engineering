import pino, { type Logger } from "pino";

/** Paths that must never reach logs (envelope, signatures, keys, raw txs). */
export const REDACT_PATHS = [
  "jwe", "*.jwe", "payload", "*.payload", "signature", "*.signature", "privateKey", "*.privateKey",
  "d", "*.d", "rawTx", "*.rawTx", "raw", "*.raw", "req.headers.authorization", "req.body",
];

export function createLogger(stream?: NodeJS.WritableStream): Logger {
  return pino({ level: process.env.LOG_LEVEL ?? "info", redact: { paths: REDACT_PATHS, censor: "[redacted]" } }, stream as any);
}
