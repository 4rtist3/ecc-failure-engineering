import { exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import { createCipheriv, randomBytes } from "node:crypto";
import { beforeAll, describe, expect, test } from "vitest";
import { encryptOrderPayload, ENVELOPE_TYP } from "../../src/envelope/client.js";
import { concatKdf, decryptEnvelope, decryptEnvelopeLegacy } from "../../src/envelope/decrypt.js";
import { isOnP256, p256EcdhX, p256Multiply } from "../../src/envelope/p256.js";

const KID = "rx-legacy-1";
let priv: CryptoKey;
let pub: CryptoKey;
let privJwk: JWK;
let pubJwk: JWK;
const resolveKey = async (kid: string) => (kid === KID ? priv : null);
const resolveJwk = async (kid: string) => (kid === KID ? privJwk : null);
const payload = { schemaVersion: 1, order: { a: "1" }, signature: "0x00" };

const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const bytes32 = (v: bigint) => Buffer.from(v.toString(16).padStart(64, "0"), "hex");
const scalar = () => BigInt(`0x${Buffer.from(privJwk.d!, "base64url").toString("hex")}`);

beforeAll(async () => {
  const kp = await generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
  priv = kp.privateKey as CryptoKey;
  pub = kp.publicKey as CryptoKey;
  privJwk = await exportJWK(priv);
  pubJwk = await exportJWK(pub);
});

/** The attacker's seal: a compact JWE whose epk is the given point and whose CEK comes from `z`. */
function sealTo(epk: { x: bigint; y: bigint }, z: Uint8Array, kid = KID, obj: object = payload) {
  const header = { alg: "ECDH-ES", enc: "A256GCM", kid, typ: ENVELOPE_TYP, epk: { kty: "EC", crv: "P-256", x: b64(bytes32(epk.x)), y: b64(bytes32(epk.y)) } };
  const h = b64(JSON.stringify(header));
  const iv = randomBytes(12);
  const enc = createCipheriv("aes-256-gcm", concatKdf(z, "A256GCM", 256), iv);
  enc.setAAD(Buffer.from(h, "ascii"));
  const ct = Buffer.concat([enc.update(JSON.stringify(obj)), enc.final(), enc.getAuthTag()]);
  return `${h}..${b64(iv)}.${b64(ct.subarray(0, ct.length - 16))}.${b64(ct.subarray(ct.length - 16))}`;
}

describe("P-256 arithmetic", () => {
  test("raw ECDH equals WebCrypto deriveBits on a genuine point", async () => {
    const x = BigInt(`0x${Buffer.from(pubJwk.x!, "base64url").toString("hex")}`);
    const y = BigInt(`0x${Buffer.from(pubJwk.y!, "base64url").toString("hex")}`);
    expect(isOnP256(x, y)).toBe(true);
    const web = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256));
    expect(p256EcdhX(scalar(), x, y)).toEqual(web);
    // and the generator is on the curve, doubled and halved consistently
    const G = { x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n, y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n };
    expect(isOnP256(G.x, G.y)).toBe(true);
    const twoG = p256Multiply(2n, G.x, G.y)!;
    expect(isOnP256(twoG.x, twoG.y)).toBe(true);
    expect(p256Multiply(2n, twoG.x, twoG.y)).toEqual(p256Multiply(4n, G.x, G.y));
  });

  test("off-curve points are recognised, the point at infinity encodes as zeroes", () => {
    expect(isOnP256(1n, 1n)).toBe(false);
    // (1, 0) has order 2 on the curve y² = x³ − 3x + b' it defines: 2·P = O
    expect(p256Multiply(2n, 1n, 0n)).toBeNull();
    expect(p256EcdhX(2n, 1n, 0n)).toEqual(new Uint8Array(32));
    expect(p256EcdhX(3n, 1n, 0n).toString()).toEqual(new Uint8Array(31).toString() + ",1");
  });
});

describe("SEC-C01 — strict receiver vs legacy receiver", () => {
  test("a genuine envelope decrypts identically on both paths", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    const strict = await decryptEnvelope(jwe, resolveKey);
    expect(strict).toEqual({ ok: true, payload, kid: KID });
    expect(await decryptEnvelopeLegacy(jwe, resolveJwk)).toEqual(strict);
  });

  test("the hand-rolled KDF is bit-for-bit what jose derives for the same envelope", async () => {
    const jwe = await encryptOrderPayload(payload, pubJwk, KID);
    const header = JSON.parse(Buffer.from(jwe.split(".")[0], "base64url").toString("utf8"));
    const epk = (await importJWK(header.epk, "ECDH-ES")) as CryptoKey;
    // RFC 7518 §4.6.2 (direct key agreement): AlgorithmID is the `enc` header, Z is the x-coordinate of d·epk
    const z = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: epk }, priv, 256));
    const cek = await crypto.subtle.importKey("raw", new Uint8Array(concatKdf(z, "A256GCM", 256)), "AES-GCM", false, ["decrypt"]);
    const parts = jwe.split(".");
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(parts[2], "base64url"), additionalData: Buffer.from(parts[0], "ascii"), tagLength: 128 }, cek, Buffer.concat([Buffer.from(parts[3], "base64url"), Buffer.from(parts[4], "base64url")]));
    expect(JSON.parse(new TextDecoder().decode(pt))).toEqual(payload);
    expect(concatKdf(z, "ECDH-ES", 256)).not.toEqual(concatKdf(z, "A256GCM", 256)); // the AlgorithmID is not the `alg`
  });

  test("strict refuses an off-curve ephemeral point before touching the key", async () => {
    const probe = sealTo({ x: 1n, y: 1n }, new Uint8Array(32));
    expect(await decryptEnvelope(probe, resolveKey)).toEqual({ ok: false, reason: "epk_point" });
    expect(await decryptEnvelope(probe, () => { throw new Error("key must not be resolved"); })).toEqual({ ok: false, reason: "epk_point" });
  });

  test("legacy multiplies the point as supplied: wrong Z → tag failure, right Z → accepted", async () => {
    const off = { x: 1n, y: 1n };
    const wrong = sealTo(off, new Uint8Array(32));
    expect(await decryptEnvelopeLegacy(wrong, resolveJwk)).toEqual({ ok: false, reason: "decrypt" });
    const right = sealTo(off, p256EcdhX(scalar(), off.x, off.y));
    expect(await decryptEnvelopeLegacy(right, resolveJwk)).toEqual({ ok: true, payload, kid: KID });
    expect(await decryptEnvelope(right, resolveKey)).toEqual({ ok: false, reason: "epk_point" }); // the control still stands
  });

  test("the oracle is observable: a point of order 2 reveals the parity of the receiver scalar", async () => {
    const orderTwo = { x: 1n, y: 0n }; // d·P = O (Z = 0…0) iff d is even, else P (Z = 0…01)
    const asEven = await decryptEnvelopeLegacy(sealTo(orderTwo, new Uint8Array(32)), resolveJwk);
    const asOdd = await decryptEnvelopeLegacy(sealTo(orderTwo, p256EcdhX(3n, 1n, 0n)), resolveJwk);
    const even = (scalar() & 1n) === 0n;
    expect(asEven.ok).toBe(even);
    expect(asOdd.ok).toBe(!even); // exactly one guess passes the tag
  });

  test("legacy keeps every other header check", async () => {
    const good = await encryptOrderPayload(payload, pubJwk, KID);
    const s = good.split(".");
    const header = JSON.parse(Buffer.from(s[0], "base64url").toString());
    const withHeader = (h: object) => [b64(JSON.stringify(h)), ...s.slice(1)].join(".");
    const dup = (raw: string) => [b64(raw), ...s.slice(1)].join(".");
    const cases: [string, string][] = [
      [withHeader({ ...header, alg: "ECDH-ES+A256KW" }), "alg_enc_typ"],
      [withHeader({ ...header, epk: { ...header.epk, crv: "P-384" } }), "epk_curve"],
      [withHeader({ ...header, epk: { ...header.epk, x: b64("short") } }), "epk_curve"],
      [withHeader({ ...header, extra: 1 }), "header_fields"],
      [dup(Buffer.from(s[0], "base64url").toString().replace('"kid":', '"kid":"x","kid":')), "header_duplicate"],
      [withHeader({ ...header, kid: "rx-nobody" }), "unknown_kid"],
      ["a.b.c.d.e", "segments"],
      ["", "not_string"],
    ];
    for (const [jwe, reason] of cases) {
      expect(await decryptEnvelopeLegacy(jwe, resolveJwk), reason).toEqual({ ok: false, reason });
      expect(await decryptEnvelope(jwe, resolveKey), reason).toEqual({ ok: false, reason });
    }
    // tampered tag / truncated tag: both paths end at the GCM check
    const flipped = good.slice(0, -2) + (good.endsWith("AA") ? "BB" : "AA");
    expect(await decryptEnvelopeLegacy(flipped, resolveJwk)).toEqual({ ok: false, reason: "decrypt" });
    expect(await decryptEnvelope(flipped, resolveKey)).toEqual({ ok: false, reason: "decrypt" });
    const [h, , iv, ct, tag] = s;
    expect(await decryptEnvelopeLegacy([h, "", iv, ct, tag.slice(0, -4)].join("."), resolveJwk)).toEqual({ ok: false, reason: "decrypt" });
    // legacy never resolves a key it was not given
    expect(await decryptEnvelopeLegacy(good, async () => null)).toEqual({ ok: false, reason: "unknown_kid" });
  });
});
