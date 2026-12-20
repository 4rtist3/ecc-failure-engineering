import { compactDecrypt, type JWK } from "jose";
import { createDecipheriv, createHash } from "node:crypto";
import { ENVELOPE_TYP } from "./client.js";
import { isOnP256, p256EcdhX, P256_BYTES } from "./p256.js";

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
  | "epk_point"
  | "unknown_kid"
  | "decrypt"
  | "payload_json";

export type DecryptResult = { ok: true; payload: unknown; kid: string } | { ok: false; reason: EnvelopeRejectReason };

interface ParsedEnvelope {
  compact: string;
  aad: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
  kid: string;
  epk: { x: bigint; y: bigint };
}

const no = (reason: EnvelopeRejectReason): { ok: false; reason: EnvelopeRejectReason } => ({ ok: false, reason });

/** Decode exactly `len` bytes of base64url into a bigint, or null for any other length or a non-base64url string.
 * Node's decoder silently drops characters outside the alphabet, so a 32-byte result could otherwise come from a
 * string that is not canonical base64url — and the point this feeds (isOnP256) must see the same bytes jose will
 * rebuild from the header (14B-114). */
function coord(s: string, len: number): bigint | null {
  if (!B64URL.test(s)) return null;
  const b = Buffer.from(s, "base64url");
  return b.length === len ? BigInt(`0x${b.toString("hex")}`) : null;
}

/**
 * All header/segment checks shared by both receivers (ADR 0003). Everything here runs before any
 * key material is touched; `reason` is for internal logs only — the API maps every failure to one
 * public error.
 */
function parseEnvelope(compact: unknown): ParsedEnvelope | { ok: false; reason: EnvelopeRejectReason } {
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
  const x = coord(epk.x, P256_BYTES);
  const y = coord(epk.y, P256_BYTES);
  if (x === null || y === null) return no("epk_curve");
  return {
    compact,
    aad: new Uint8Array(Buffer.from(parts[0], "ascii")),
    iv: new Uint8Array(Buffer.from(parts[2], "base64url")),
    ciphertext: new Uint8Array(Buffer.from(parts[3], "base64url")),
    tag: new Uint8Array(Buffer.from(parts[4], "base64url")),
    kid: header.kid,
    epk: { x, y },
  };
}

function decodePlaintext(plaintext: Uint8Array, kid: string): DecryptResult {
  try {
    return { ok: true, payload: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)), kid };
  } catch {
    return no("payload_json");
  }
}

/**
 * Strict JWE Compact receiver (ADR 0003): ECDH-ES + A256GCM on P-256 only.
 *
 * SEC-C01: the ephemeral point must lie on P-256 before any key agreement. An off-curve point
 * would otherwise be multiplied with the receiver scalar on some other curve y² = x³ − 3x + b',
 * turning the accept/reject of the GCM tag into an oracle on d (invalid-curve attack, Track D).
 * The check is explicit here rather than left to the runtime's key import, so the control is one
 * visible line a test can point at — and one a profile switches off by selecting the legacy path.
 */
export async function decryptEnvelope(
  compact: unknown,
  resolveKey: (kid: string) => Promise<CryptoKey | null>,
): Promise<DecryptResult> {
  const parsed = parseEnvelope(compact);
  if (!("epk" in parsed)) return parsed;
  if (!isOnP256(parsed.epk.x, parsed.epk.y)) return no("epk_point");
  const key = await resolveKey(parsed.kid);
  if (!key) return no("unknown_kid");
  let plaintext: Uint8Array;
  try {
    ({ plaintext } = await compactDecrypt(parsed.compact, key, {
      keyManagementAlgorithms: ["ECDH-ES"],
      contentEncryptionAlgorithms: ["A256GCM"],
    }));
  } catch {
    return no("decrypt");
  }
  return decodePlaintext(plaintext, parsed.kid);
}

/**
 * INTENTIONALLY INCOMPLETE — the legacy receiver. Selected by orders/service.ts ONLY when the
 * deployed profile has receiver.validate_point=false (SEC-C01 off).
 *
 * Same header checks as the strict receiver, but the key agreement is done in-house with the
 * receiver scalar and the ephemeral point *as supplied*: no on-curve check, no subgroup check.
 * d·P is computed on whatever curve the point happens to sit on, so the only thing standing
 * between an attacker's probe and a 202 is the GCM tag — i.e. knowledge of Z = x(d·P), which a
 * small-order point reduces to guessing d mod ord(P). That is the fault under study; do not
 * "fix" it here, switch the profile to fixed/standard instead.
 */
export async function decryptEnvelopeLegacy(
  compact: unknown,
  resolveJwk: (kid: string) => Promise<JWK | null>,
): Promise<DecryptResult> {
  const parsed = parseEnvelope(compact);
  if (!("epk" in parsed)) return parsed;
  const jwk = await resolveJwk(parsed.kid);
  if (!jwk) return no("unknown_kid");
  let plaintext: Uint8Array;
  try {
    plaintext = legacyOpen(parsed, jwk);
  } catch {
    return no("decrypt");
  }
  return decodePlaintext(plaintext, parsed.kid);
}

function legacyOpen(e: ParsedEnvelope, priv: JWK): Uint8Array {
  const d = coord(String(priv.d), P256_BYTES);
  if (d === null || d <= 0n) throw new Error("receiver key has no scalar");
  if (e.iv.length !== 12 || e.tag.length !== 16) throw new Error("A256GCM needs a 96-bit IV and a 128-bit tag");
  // SEC-C01 OFF — the fault: no isOnP256(e.epk.x, e.epk.y) before the multiplication.
  const z = p256EcdhX(d, e.epk.x, e.epk.y);
  // RFC 7518 §4.6.2: in Direct Key Agreement (ECDH-ES), AlgorithmID is the `enc` value ("A256GCM").
  const cek = concatKdf(z, "A256GCM", 256);
  const dec = createDecipheriv("aes-256-gcm", cek, e.iv);
  dec.setAAD(e.aad);
  dec.setAuthTag(e.tag);
  return new Uint8Array(Buffer.concat([dec.update(e.ciphertext), dec.final()]));
}

/** Concat KDF (NIST SP 800-56A §5.8.1, SHA-256) as RFC 7518 §4.6.2 and jose compute it: no apu/apv. */
export function concatKdf(z: Uint8Array, alg: string, keyBits: number): Buffer {
  const u32 = (n: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0);
    return b;
  };
  const a = Buffer.from(alg, "utf8");
  const otherInfo = Buffer.concat([u32(a.length), a, u32(0), u32(0), u32(keyBits)]);
  const out = Buffer.alloc(Math.ceil(keyBits / 256) * 32);
  for (let i = 1; (i - 1) * 32 < out.length; i++) {
    createHash("sha256").update(Buffer.concat([u32(i), z, otherInfo])).digest().copy(out, (i - 1) * 32);
  }
  return out.subarray(0, keyBits >> 3);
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
