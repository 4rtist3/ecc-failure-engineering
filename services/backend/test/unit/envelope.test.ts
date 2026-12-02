import { CompactEncrypt, exportJWK, generateKeyPair, type JWK } from "jose";
import { beforeAll, describe, expect, test } from "vitest";
import { decryptEnvelope, MAX_ENVELOPE_BYTES } from "../../src/envelope/decrypt.js";
import { encryptOrderPayload, ENVELOPE_TYP } from "../../src/envelope/client.js";

const KID = "rx-test-1";
let priv: CryptoKey;
let pubJwk: JWK;
const resolve = async (kid: string) => (kid === KID ? priv : null);
const payload = { schemaVersion: 1, order: { a: "1" }, signature: "0x00" };

const b64 = (s: string) => Buffer.from(s).toString("base64url");
const segs = (c: string) => c.split(".");
const flip = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);

beforeAll(async () => {
  const kp = await generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
  priv = kp.privateKey as CryptoKey;
  pubJwk = await exportJWK(kp.publicKey);
});

async function rawEncrypt(header: Record<string, unknown>, key = pubJwk) {
  const { importJWK } = await import("jose");
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader(header as any)
    .encrypt(await importJWK(key, "ECDH-ES"));
}

describe("JWE envelope", () => {
  test("API01_roundtrip", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    const r = await decryptEnvelope(jwe, resolve);
    expect(r).toEqual({ ok: true, payload, kid: KID });
  });

  test("API02_tamper_each_segment", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    for (const i of [0, 2, 3, 4]) {
      const s = segs(jwe);
      s[i] = flip(s[i]);
      const r = await decryptEnvelope(s.join("."), resolve);
      expect(r.ok, `segment ${i}`).toBe(false);
    }
  });

  test("API03_wrong_alg_enc_curve", async () => {
    const a128 = await rawEncrypt({ alg: "ECDH-ES", enc: "A128GCM", kid: KID, typ: ENVELOPE_TYP });
    expect((await decryptEnvelope(a128, resolve)).ok).toBe(false);
    const kw = await rawEncrypt({ alg: "ECDH-ES+A256KW", enc: "A256GCM", kid: KID, typ: ENVELOPE_TYP });
    expect((await decryptEnvelope(kw, resolve)).ok).toBe(false);
    const p384 = await generateKeyPair("ECDH-ES", { crv: "P-384", extractable: true });
    const c384 = await rawEncrypt({ alg: "ECDH-ES", enc: "A256GCM", kid: KID, typ: ENVELOPE_TYP }, await exportJWK(p384.publicKey));
    const r = await decryptEnvelope(c384, resolve);
    expect(r).toMatchObject({ ok: false, reason: "epk_curve" });
  });

  test("API04_malformed", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    const s = segs(jwe);
    const header = JSON.parse(Buffer.from(s[0], "base64url").toString());
    const withHeader = (h: object) => [b64(JSON.stringify(h)), ...s.slice(1)].join(".");
    const cases: unknown[] = [
      s.slice(0, 4).join("."),
      [...s, "x"].join("."),
      [b64("not json"), ...s.slice(1)].join("."),
      withHeader({ ...header, zip: "DEF" }),
      withHeader({ ...header, extra: 1 }),
      withHeader({ ...header, epk: { kty: "EC", crv: "P-256", x: header.epk.x } }),
      withHeader({ ...header, typ: "JWT" }),
      withHeader({ ...header, kid: undefined }),
      { jwe },
      12345,
      null,
      "",
    ];
    for (const c of cases) {
      const r = await decryptEnvelope(c, resolve);
      expect(r.ok, JSON.stringify(c).slice(0, 60)).toBe(false);
    }
  });

  test("I8_duplicate_header_members_rejected", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    const s = segs(jwe);
    const raw = Buffer.from(s[0], "base64url").toString();
    const dupTop = raw.replace('"kid":', '"kid":"other","kid":');
    const dupEpk = raw.replace('"crv":"P-256"', '"crv":"P-256","crv":"P-256"');
    for (const h of [dupTop, dupEpk]) {
      const r = await decryptEnvelope([b64(h), ...s.slice(1)].join("."), resolve);
      expect(r).toMatchObject({ ok: false, reason: "header_duplicate" });
    }
  });

  test("oversize_rejected_before_decode", async () => {
    const r = await decryptEnvelope("a".repeat(MAX_ENVELOPE_BYTES + 1), resolve);
    expect(r).toMatchObject({ ok: false, reason: "too_large" });
  });

  test("unknown_kid", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, "rx-unknown");
    expect(await decryptEnvelope(jwe, resolve)).toMatchObject({ ok: false, reason: "unknown_kid" });
  });

  test("payload_not_json_rejected", async () => {
    const { importJWK } = await import("jose");
    const jwe = await new CompactEncrypt(new TextEncoder().encode("not json"))
      .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM", kid: KID, typ: ENVELOPE_TYP })
      .encrypt(await importJWK(pubJwk, "ECDH-ES"));
    expect(await decryptEnvelope(jwe, resolve)).toMatchObject({ ok: false, reason: "payload_json" });
  });
});
