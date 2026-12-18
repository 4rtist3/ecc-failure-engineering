import { createHmac, createSign, createPublicKey } from "node:crypto";
import { mkdtempSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, test } from "vitest";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { buildApp } from "../../src/api/app.js";
import { challengeMessage } from "../../src/auth/challenge.js";
import { issueToken, JWT_AUDIENCE, JWT_ISSUER } from "../../src/auth/token.js";
import { STRICT, verifyJwt, type AuthDeps } from "../../src/auth/verify.js";
import { jwtCanonicalSignature, loadFaults, PROFILES_DIR, SAFE_FAULTS } from "../../src/faults.js";
import { loadOrCreateJwtKeyring, newJwtKeyring } from "../../src/keys/jwtKeys.js";
import { MemoryChallengeStore } from "../helpers/memoryChallengeStore.js";

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const b64 = (o: unknown) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");
const A = privateKeyToAccount(generatePrivateKey());
const B = privateKeyToAccount(generatePrivateKey());
const T0 = new Date("2026-06-01T00:00:00Z");
const sec = (d: Date) => Math.floor(d.getTime() / 1000);

let ring = newJwtKeyring("jwt-test-1");
let now = T0;
let store: MemoryChallengeStore;
const fakeDb = { query: async () => ({ rows: [], rowCount: 0 }) } as any;

function mkApp(canonicalSignature = true) {
  const auth: AuthDeps & { store: MemoryChallengeStore } = { ring, policy: { canonicalSignature }, now: () => now, store };
  return buildApp({ cfg: { chainId: 31337, router: "0x1", faults: SAFE_FAULTS } as any, client: {} as any, db: fakeDb, auth });
}

async function login(app: ReturnType<typeof mkApp>, acct = A): Promise<string> {
  const ch = (await app.inject({ method: "POST", url: "/auth/challenge", payload: { address: acct.address } })).json();
  const signature = await acct.signMessage({ message: challengeMessage(acct.address, ch) });
  const r = await app.inject({ method: "POST", url: "/auth/token", payload: { address: acct.address, signature } });
  expect(r.statusCode).toBe(200);
  return r.json().token;
}

/** Hand-sign an ES256 JWT with the ring key; `mut` can edit header/claims/signature. */
function forge(opts: { header?: object; claims?: object; sigMut?: (r: bigint, s: bigint) => [bigint, bigint] } = {}) {
  const header = { alg: "ES256", kid: ring.signKid, typ: "JWT", ...opts.header };
  const iat = sec(now);
  const claims = { iss: JWT_ISSUER, aud: JWT_AUDIENCE, sub: A.address.toLowerCase(), iat, exp: iat + 600, ...opts.claims };
  const input = `${b64(header)}.${b64(claims)}`;
  const raw = createSign("SHA256").update(input).sign({ key: ring.signKey, dsaEncoding: "ieee-p1363" });
  let r = BigInt(`0x${raw.subarray(0, 32).toString("hex")}`), s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
  [r, s] = (opts.sigMut ?? lowS)(r, s);
  const sig = Buffer.from(r.toString(16).padStart(64, "0") + s.toString(16).padStart(64, "0"), "hex");
  return `${input}.${sig.toString("base64url")}`;
}
const lowS = (r: bigint, s: bigint): [bigint, bigint] => [r, s > N / 2n ? N - s : s];
const highS = (r: bigint, s: bigint): [bigint, bigint] => [r, s > N / 2n ? s : N - s];

beforeEach(() => {
  ring = newJwtKeyring("jwt-test-1");
  now = T0;
  store = new MemoryChallengeStore();
});

describe("login", () => {
  test("issued_tokens_are_always_canonical_low_s", async () => {
    for (let i = 0; i < 40; i++) await expect(verifyJwt(await issueToken(ring, A.address, now), ring, STRICT, now)).resolves.toBeDefined();
  });

  test("issues_es256_token_for_valid_wallet_signature", async () => {
    const app = mkApp();
    const token = await login(app);
    const [h, p] = token.split(".").slice(0, 2).map((x) => JSON.parse(Buffer.from(x, "base64url").toString()));
    expect(h).toMatchObject({ alg: "ES256", kid: "jwt-test-1" });
    expect(p).toMatchObject({ iss: JWT_ISSUER, aud: JWT_AUDIENCE, sub: A.address.toLowerCase() });
    expect(p.exp - p.iat).toBeLessThanOrEqual(900);
    expect((await verifyJwt(token, ring, STRICT, now)).sub).toBe(A.address.toLowerCase());
  });

  test("challenge_returns_nonce_and_short_exp", async () => {
    const r = (await mkApp().inject({ method: "POST", url: "/auth/challenge", payload: { address: A.address } })).json();
    expect(r.nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(r.exp - sec(now)).toBeLessThanOrEqual(300);
  });

  test("challenge_issue_keeps_unexpired_challenge_and_rotates_after_expiry", async () => {
    const first = await store.issue(A.address, now);
    const second = await store.issue(A.address, new Date(now.getTime() + 1000));
    expect(second).toEqual(first); // an in-flight login is not overwritten by a new challenge request
    const later = new Date((first.exp + 1) * 1000);
    const third = await store.issue(A.address, later);
    expect(third.nonce).not.toBe(first.nonce);
    expect(third.exp).toBeGreaterThan(first.exp);
  });

  test("challenge_is_single_use", async () => {
    const app = mkApp();
    const ch = (await app.inject({ method: "POST", url: "/auth/challenge", payload: { address: A.address } })).json();
    const signature = await A.signMessage({ message: challengeMessage(A.address, ch) });
    const go = () => app.inject({ method: "POST", url: "/auth/token", payload: { address: A.address, signature } });
    expect((await go()).statusCode).toBe(200);
    expect((await go()).statusCode).toBe(401);
  });

  test("expired_challenge_rejected", async () => {
    const app = mkApp();
    const ch = (await app.inject({ method: "POST", url: "/auth/challenge", payload: { address: A.address } })).json();
    const signature = await A.signMessage({ message: challengeMessage(A.address, ch) });
    now = new Date((ch.exp + 1) * 1000);
    expect((await app.inject({ method: "POST", url: "/auth/token", payload: { address: A.address, signature } })).statusCode).toBe(401);
  });

  test("signature_by_other_wallet_rejected_and_does_not_burn_challenge", async () => {
    const app = mkApp();
    const ch = (await app.inject({ method: "POST", url: "/auth/challenge", payload: { address: A.address } })).json();
    const forged = await B.signMessage({ message: challengeMessage(A.address, ch) });
    expect((await app.inject({ method: "POST", url: "/auth/token", payload: { address: A.address, signature: forged } })).statusCode).toBe(401);
    const good = await A.signMessage({ message: challengeMessage(A.address, ch) });
    expect((await app.inject({ method: "POST", url: "/auth/token", payload: { address: A.address, signature: good } })).statusCode).toBe(200);
  });

  test("bad_input_400", async () => {
    const app = mkApp();
    expect((await app.inject({ method: "POST", url: "/auth/challenge", payload: { address: "0x12" } })).statusCode).toBe(400);
    expect((await app.inject({ method: "POST", url: "/auth/token", payload: { address: A.address, signature: "0x00" } })).statusCode).toBe(400);
  });
});

describe("strict verifier", () => {
  test("accepts_a_well_formed_token", async () => {
    await expect(verifyJwt(forge(), ring, STRICT, now)).resolves.toMatchObject({ kid: "jwt-test-1" });
  });

  test("rejects_alg_none", async () => {
    const claims = { iss: JWT_ISSUER, aud: JWT_AUDIENCE, sub: A.address.toLowerCase(), exp: sec(now) + 600 };
    for (const alg of ["none", "None"]) {
      const t = `${b64({ alg, kid: ring.signKid })}.${b64(claims)}.`;
      await expect(verifyJwt(t, ring, STRICT, now)).rejects.toThrow();
    }
  });

  test("rejects_alg_confusion_hs256", async () => {
    // Classic attack: HS256 token MAC'd with the EC public key bytes as the HMAC secret.
    const pub = ring.publicKeys.get(ring.signKid)!;
    const claims = { iss: JWT_ISSUER, aud: JWT_AUDIENCE, sub: A.address.toLowerCase(), exp: sec(now) + 600 };
    for (const secret of [pub.export({ format: "der", type: "spki" }), Buffer.from(pub.export({ format: "pem", type: "spki" }) as string)]) {
      const input = `${b64({ alg: "HS256", kid: ring.signKid })}.${b64(claims)}`;
      const t = `${input}.${createHmac("sha256", secret).update(input).digest("base64url")}`;
      await expect(verifyJwt(t, ring, STRICT, now)).rejects.toThrow(/ES256/);
    }
  });

  test("rejects_expired", async () => {
    const t = forge({ claims: { exp: sec(now) - 1 } });
    await expect(verifyJwt(t, ring, STRICT, now)).rejects.toThrow();
    const ok = await issueToken(ring, A.address, now);
    await expect(verifyJwt(ok, ring, STRICT, new Date(now.getTime() + 901_000))).rejects.toThrow();
  });

  test("rejects_wrong_kid", async () => {
    await expect(verifyJwt(forge({ header: { kid: "jwt-evil" } }), ring, STRICT, now)).rejects.toThrow(/kid/);
    await expect(verifyJwt(forge({ header: { kid: undefined } }), ring, STRICT, now)).rejects.toThrow(/kid/);
  });

  test("rejects_token_signed_by_unlisted_key_under_listed_kid", async () => {
    const other = newJwtKeyring("jwt-test-1");
    await expect(verifyJwt(await issueToken(other, A.address, now), ring, STRICT, now)).rejects.toThrow();
  });

  test("rejects_wrong_iss_and_aud", async () => {
    await expect(verifyJwt(forge({ claims: { iss: "evil" } }), ring, STRICT, now)).rejects.toThrow();
    await expect(verifyJwt(forge({ claims: { aud: "other" } }), ring, STRICT, now)).rejects.toThrow();
  });

  test("rejects_embedded_jwk_header", async () => {
    await expect(verifyJwt(forge({ header: { jwk: { kty: "EC" } } }), ring, STRICT, now)).rejects.toThrow();
  });

  test("rejects_a_token_whose_typ_is_not_JWT", async () => {
    // Same key, same claims, same signature — only the declared type differs (cross-token confusion).
    await expect(verifyJwt(forge({ header: { typ: "at+jwt" } }), ring, STRICT, now)).rejects.toThrow(/typ/);
    await expect(verifyJwt(forge({ header: { typ: "JOSE" } }), ring, STRICT, now)).rejects.toThrow(/typ/);
    // `typ` absent entirely: JSON.stringify drops the undefined key, so the header really has no typ.
    const noTyp = forge({ header: { typ: undefined } });
    expect(JSON.parse(Buffer.from(noTyp.split(".")[0], "base64url").toString())).not.toHaveProperty("typ");
    await expect(verifyJwt(noTyp, ring, STRICT, now)).rejects.toThrow(/typ/);
    // …and the issued token (typ: JWT) still verifies.
    await expect(verifyJwt(forge(), ring, STRICT, now)).resolves.toMatchObject({ kid: "jwt-test-1" });
    // end to end through the API
    const url = `/wallets/${A.address}/orders`;
    for (const t of [forge({ header: { typ: "at+jwt" } }), noTyp]) {
      expect((await mkApp().inject({ method: "GET", url, headers: { authorization: `Bearer ${t}` } })).statusCode).toBe(401);
    }
  });

  test("rejects_non_canonical_high_s_signature", async () => {
    await expect(verifyJwt(forge({ sigMut: highS }), ring, STRICT, now)).rejects.toThrow(/high-s/);
  });

  test("rejects_tampered_payload", async () => {
    const [h, , s] = forge().split(".");
    const p = b64({ iss: JWT_ISSUER, aud: JWT_AUDIENCE, sub: B.address.toLowerCase(), exp: sec(now) + 600 });
    await expect(verifyJwt(`${h}.${p}.${s}`, ring, STRICT, now)).rejects.toThrow();
  });
});

describe("order history requires JWT", () => {
  const url = (a: string) => `/wallets/${a}/orders?limit=5`;

  test("history_requires_jwt_sub_matches_address", async () => {
    const app = mkApp();
    expect((await app.inject({ method: "GET", url: url(A.address) })).statusCode).toBe(401);
    expect((await app.inject({ method: "GET", url: url(A.address), headers: { authorization: "Bearer garbage" } })).statusCode).toBe(401);
    const tokA = await login(app, A);
    const own = await app.inject({ method: "GET", url: url(A.address), headers: { authorization: `Bearer ${tokA}` } });
    expect(own.statusCode).toBe(200);
    expect(own.json()).toEqual({ items: [], nextCursor: null });
    // lower/checksum case of the same address is the same wallet
    expect((await app.inject({ method: "GET", url: url(A.address.toLowerCase()), headers: { authorization: `Bearer ${tokA}` } })).statusCode).toBe(200);
    // wallet A may not read wallet B's history
    const other = await app.inject({ method: "GET", url: url(B.address), headers: { authorization: `Bearer ${tokA}` } });
    expect(other.statusCode).toBe(403);
    expect(other.json().code).toBe("FORBIDDEN");
  });

  test("history_is_closed_when_auth_is_not_wired", async () => {
    const app = buildApp({ cfg: { chainId: 31337, router: "0x1", faults: SAFE_FAULTS } as any, client: {} as any, db: fakeDb });
    expect((await app.inject({ method: "GET", url: url(A.address) })).statusCode).toBe(401);
  });

  test("expired_token_rejected_by_history", async () => {
    const app = mkApp();
    const tok = await login(app);
    now = new Date(now.getTime() + 16 * 60_000);
    expect((await app.inject({ method: "GET", url: url(A.address), headers: { authorization: `Bearer ${tok}` } })).statusCode).toBe(401);
  });
});

describe("weak policy (SEC-V01 off)", () => {
  test("weak_policy_accepts_non_canonical_when_SEC_V01_off", async () => {
    const t = forge({ sigMut: highS }); // genuine signature, malleated to (r, n-s)
    await expect(verifyJwt(t, ring, STRICT, now)).rejects.toThrow(/high-s/);
    await expect(verifyJwt(t, ring, { canonicalSignature: false }, now)).resolves.toMatchObject({ sub: A.address.toLowerCase() });
    // end to end through the API
    const url = `/wallets/${A.address}/orders`;
    expect((await mkApp(true).inject({ method: "GET", url, headers: { authorization: `Bearer ${t}` } })).statusCode).toBe(401);
    expect((await mkApp(false).inject({ method: "GET", url, headers: { authorization: `Bearer ${t}` } })).statusCode).toBe(200);
  });

  test("weak_policy_loosens_only_the_signature_canonicality", async () => {
    const weak = { canonicalSignature: false };
    await expect(verifyJwt(forge({ header: { alg: "none" } }), ring, weak, now)).rejects.toThrow();
    await expect(verifyJwt(forge({ claims: { exp: sec(now) - 1 }, sigMut: highS }), ring, weak, now)).rejects.toThrow();
    await expect(verifyJwt(forge({ header: { kid: "x" }, sigMut: highS }), ring, weak, now)).rejects.toThrow();
  });

  test("policy_flag_comes_from_the_SEC_V01_verifier_switch", () => {
    for (const p of ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build"] as const) {
      const f = loadFaults(p, PROFILES_DIR);
      expect(jwtCanonicalSignature(f)).toBe(true);
    }
    const g = loadFaults("G_weak_policy", PROFILES_DIR);
    expect(g.disabled_controls).toEqual(["SEC-V01"]);
    expect(jwtCanonicalSignature(g)).toBe(false);
  });
});

describe("jwt keyring on disk", () => {
  test("generated_once_0600_exposed_by_kid_and_reloaded", () => {
    const dir = mkdtempSync(join(tmpdir(), "ecclab-jwt-"));
    const a = loadOrCreateJwtKeyring(dir);
    const files = readdirSync(join(dir, "jwt"));
    expect(files).toEqual([`${a.signKid}.json`]);
    expect(statSync(join(dir, "jwt", files[0])).mode & 0o777).toBe(0o600);
    const b = loadOrCreateJwtKeyring(dir);
    expect(b.signKid).toBe(a.signKid);
    expect([...b.publicKeys.keys()]).toEqual([a.signKid]);
    expect(createPublicKey(a.signKey).asymmetricKeyDetails?.namedCurve).toBe("prime256v1");
  });
});
