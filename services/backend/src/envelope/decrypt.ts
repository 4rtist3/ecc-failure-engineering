import { compactDecrypt } from "jose";
import { ENVELOPE_TYP } from "./client.js";

export const MAX_ENVELOPE_BYTES = 16 * 1024;
const ALLOWED_HEADER = new Set(["alg", "enc", "kid", "epk", "typ"]);
const B64URL = /^[A-Za-z0-9_-]*$/;

export type EnvelopeRejectReason =
  | "not_string"
  | "too_large"
  | "segments"
  | "header_json"
  | "header_duplicate"
  | "header_fields"
  | "alg_enc_typ"
  | "epk_curve"
  | "unknown_kid"
  | "decrypt"
  | "payload_json";

export type DecryptResult = { ok: true; payload: unknown; kid: string } | { ok: false; reason: EnvelopeRejectReason };

/**
 * Strict JWE Compact receiver (ADR 0003): ECDH-ES + A256GCM on P-256 only. All checks run before any
 * key agreement; `reason` is for internal logs only — the API maps every failure to one public error.
 */
export async function decryptEnvelope(
  compact: unknown,
  resolveKey: (kid: string) => Promise<CryptoKey | null>,
): Promise<DecryptResult> {
  const no = (reason: EnvelopeRejectReason): DecryptResult => ({ ok: false, reason });
  if (typeof compact !== "string" || compact.length === 0) return no("not_string");
  if (Buffer.byteLength(compact) > MAX_ENVELOPE_BYTES) return no("too_large");
  const parts = compact.split(".");
  if (parts.length !== 5 || parts[1] !== "" || !parts.every((p) => B64URL.test(p))) return no("segments");
  let header: Record<string, any>;
  const headerText = Buffer.from(parts[0], "base64url").toString("utf8");
  try {
    header = JSON.parse(headerText);
  } catch {
    return no("header_json");
  }
  if (hasDuplicateKeys(headerText)) return no("header_duplicate");
  if (!header || typeof header !== "object" || Array.isArray(header)) return no("header_json");
  const keys = Object.keys(header);
  if (keys.some((k) => !ALLOWED_HEADER.has(k)) || typeof header.kid !== "string" || !header.kid) return no("header_fields");
  if (header.alg !== "ECDH-ES" || header.enc !== "A256GCM" || header.typ !== ENVELOPE_TYP) return no("alg_enc_typ");
  const epk = header.epk;
  if (!epk || epk.kty !== "EC" || epk.crv !== "P-256" || typeof epk.x !== "string" || typeof epk.y !== "string" || "d" in epk) {
    return no("epk_curve");
  }
  const key = await resolveKey(header.kid);
  if (!key) return no("unknown_kid");
  let plaintext: Uint8Array;
  try {
    ({ plaintext } = await compactDecrypt(compact, key, {
      keyManagementAlgorithms: ["ECDH-ES"],
      contentEncryptionAlgorithms: ["A256GCM"],
    }));
  } catch {
    return no("decrypt");
  }
  try {
    return { ok: true, payload: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)), kid: header.kid };
  } catch {
    return no("payload_json");
  }
}

/**
 * True when any JSON object in `text` (already known to be valid JSON) repeats a member name.
 * JSON.parse silently keeps the last value; spec 01 §3.2 / API04 require rejecting duplicated header members.
 */
export function hasDuplicateKeys(text: string): boolean {
  const stack: (Set<string> | null)[] = []; // Set for objects, null for arrays
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "{") stack.push(new Set());
    else if (c === "[") stack.push(null);
    else if (c === "}" || c === "]") stack.pop();
    else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const raw = text.slice(i, j + 1);
      let k = j + 1;
      while (k < text.length && /\s/.test(text[k])) k++;
      const top = stack[stack.length - 1];
      if (text[k] === ":" && top) {
        const name = JSON.parse(raw) as string;
        if (top.has(name)) return true;
        top.add(name);
      }
      i = j;
    }
    i++;
  }
  return false;
}
