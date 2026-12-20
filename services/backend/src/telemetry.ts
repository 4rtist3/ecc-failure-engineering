// Structured telemetry: one JSON line per record on stdout. Everything passes through redactSecrets
// first, and the policy is conservative (fail safe): when a key or value looks sensitive, it is redacted.
export const REDACTED = "[REDACTED]";

// Key names (case-insensitive substrings) whose values are never logged. `raw_tx`/`rawTx`, `serializedTransaction`
// and `signedTransaction` are a signed transaction: whoever holds one can broadcast it (14B-113).
const SECRET_KEY = /(secret|passw|passwd|pwd|token|jwt|bearer|authori[sz]ation|cookie|credential|private|priv_?key|mnemonic|seed|signing|api[-_]?key|(^|[-_.])key$|[-_]key([-_]|$)|^d$|raw_?tx|seriali[sz]ed_?transaction|signed_?transaction)/i;

// camelCase names (case-sensitive): relayerKey, accessKey, encKey, dbPass, signerSecret, ...
const SECRET_CAMEL = /[a-z0-9](Key|Secret|Token|Password|Passwd|Pass|Pwd|Jwt)([A-Z0-9]|$)/;

// Value patterns scrubbed out of free-text strings.
const VALUE_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, REDACTED], // PEM block (also truncated)
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]+/gi, `$1 ${REDACTED}`],
  [/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.?[A-Za-z0-9_-]*/g, REDACTED], // JWT-shaped
  [/\b(0x)?[0-9a-fA-F]{64}\b/g, REDACTED], // 32-byte hex: could be a private key, never a safe default
  [/\b0x[0-9a-fA-F]{120,}\b/g, REDACTED], // a serialized transaction: 32-byte words inside it never touch a word boundary
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/]+:)[^\s@\/]+@/gi, `$1${REDACTED}@`], // URL userinfo password
];

// These are 32-byte hex but public identifiers: keep them when under an explicit id key.
const ID_KEYS = new Set(["request_id", "order_hash", "tx_hash", "block_hash", "hash", "txhash", "orderhash"]);

function scrubString(s: string): string {
  return VALUE_PATTERNS.reduce((acc, [re, rep]) => acc.replace(re, rep), s);
}

export function redactSecrets(value: unknown, key = "", seen = new WeakSet<object>()): unknown {
  if (key && (SECRET_KEY.test(key) || SECRET_CAMEL.test(key))) return REDACTED;
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return REDACTED; // raw bytes: could be key material
  if (typeof value === "string") {
    return ID_KEYS.has(key.toLowerCase()) ? scrubNonHex(value) : scrubString(value);
  }
  if (typeof value === "bigint") return value.toString();
  if (value === null || typeof value !== "object") return value;
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  if (value instanceof Error) return { name: value.name, message: scrubString(value.message) };
  if (Array.isArray(value)) return value.map((v) => redactSecrets(v, key, seen));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = redactSecrets(v, k, seen);
  return out;
}

// Id fields are public hashes; still scrub bearer/JWT/URL-credential shapes but not the 32-byte-hex rule.
function scrubNonHex(s: string): string {
  return VALUE_PATTERNS.filter(([re]) => !re.source.includes("0-9a-fA-F]{64}")).reduce((a, [re, rep]) => a.replace(re, rep), s);
}

export interface TelemetryRecord {
  request_id?: string;
  order_hash?: string;
  tx_hash?: string;
  test_result?: string;
  [field: string]: unknown;
}

export interface Telemetry {
  record(rec: TelemetryRecord): void;
}

export function createTelemetry(stream: NodeJS.WritableStream = process.stdout): Telemetry {
  return {
    record(rec) {
      const safe = redactSecrets(rec) as Record<string, unknown>;
      stream.write(JSON.stringify({ ts: new Date().toISOString(), ...safe }) + "\n");
    },
  };
}
