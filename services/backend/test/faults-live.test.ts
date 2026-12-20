import { createCipheriv, randomBytes } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JWK } from "jose";
import { hashTypedData, parseSignature, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, describe, expect, test } from "vitest";
import { SECP256K1_N } from "@ecclab/crypto-vectors/policy";
import { buildApp } from "../src/api/app.js";
import { makeClient } from "../src/chain.js";
import { cliSubmit } from "../src/cli/submit.js";
import { loadConfig, type AppConfig, type Profile } from "../src/config.js";
import { ENVELOPE_TYP } from "../src/envelope/client.js";
import { concatKdf } from "../src/envelope/decrypt.js";
import { p256EcdhX } from "../src/envelope/p256.js";
import { generateReceiverKey, resolveReceiverPrivateJwk } from "../src/keys/receiverKeys.js";
import { orderDomain, orderTypes } from "../src/orders/validate.js";
import { viemRelayRpc } from "../src/relayer/rpc.js";
import { runOnce } from "../src/relayer/worker.js";
import { freshDb } from "./helpers/db.js";
import { ACCOUNT4_PK, ACCOUNT5_PK, approveRouter, makeOrder, OTHER_PK, OWNER_PK, RELAYER_PK, seal } from "./helpers/orders.js";
import { publicKeyOf } from "./helpers/receiverKeys.js";

const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const bytes32 = (v: bigint) => Buffer.from(v.toString(16).padStart(64, "0"), "hex");

function invN(a: bigint): bigint {
  let r = 1n;
  for (let e = SECP256K1_N - 2n, b = ((a % SECP256K1_N) + SECP256K1_N) % SECP256K1_N; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % SECP256K1_N;
    b = (b * b) % SECP256K1_N;
  }
  return r;
}

/** Seal an arbitrary JSON body using a chosen (possibly off-curve) epk and guessed shared secret Z. */
function craftProbe(epk: { x: bigint; y: bigint }, z: Uint8Array, kid: string, body: object): string {
  const header = { alg: "ECDH-ES", enc: "A256GCM", kid, typ: ENVELOPE_TYP, epk: { kty: "EC", crv: "P-256", x: b64(bytes32(epk.x)), y: b64(bytes32(epk.y)) } };
  const h = b64(JSON.stringify(header));
  const iv = randomBytes(12);
  const enc = createCipheriv("aes-256-gcm", concatKdf(z, "A256GCM", 256), iv);
  enc.setAAD(Buffer.from(h, "ascii"));
  const ct = Buffer.concat([enc.update(JSON.stringify(body)), enc.final(), enc.getAuthTag()]);
  return `${h}..${b64(iv)}.${b64(ct.subarray(0, ct.length - 16))}.${b64(ct.subarray(ct.length - 16))}`;
}

/** High-s twin of a valid low-s signature: (r, n - s, v flipped). */
function highSTwin(sig: Hex): Hex {
  const { r, s, v } = parseSignature(sig);
  const s2 = SECP256K1_N - BigInt(s);
  return `0x${BigInt(r).toString(16).padStart(64, "0")}${s2.toString(16).padStart(64, "0")}${(v === 27n ? 28 : 27).toString(16)}` as Hex;
}

interface Env {
  cfg: AppConfig;
  db: Awaited<ReturnType<typeof freshDb>>;
  app: ReturnType<typeof buildApp>;
  client: ReturnType<typeof makeClient>;
  kid: string;
  jwk: JWK;
  scalar: bigint;
}

const cleanups: (() => Promise<void>)[] = [];

async function startProfile(profile: Profile): Promise<Env> {
  const db = await freshDb();
  const secretsDir = mkdtempSync(join(tmpdir(), `ecclab-${profile}-`));
  mkdirSync(secretsDir, { recursive: true });
  writeFileSync(join(secretsDir, "relayer.key"), RELAYER_PK, { mode: 0o600 });
  const cfg = { ...loadConfig({ ...process.env, SWAP_PROFILE: profile }), secretsDir };
  const { kid } = await generateReceiverKey(db.pool, secretsDir, new Date());
  const jwk = (await publicKeyOf(db.pool, kid)) as JWK;
  const priv = (await resolveReceiverPrivateJwk(db.pool, secretsDir, kid, new Date()))!;
  const scalar = BigInt(`0x${Buffer.from(priv.d!, "base64url").toString("hex")}`);
  const client = makeClient(cfg);
  const app = buildApp({ cfg, client, db: db.pool });
  await app.ready();
  cleanups.push(async () => {
    await app.close();
    await db.close();
  });
  return { cfg, db, app, client, kid, jwk, scalar };
}

afterAll(async () => {
  for (const fn of cleanups.reverse()) await fn();
});

describe("live faults on the running backend (fault profiles vs fixed)", () => {
  test("/config publishes the active faults section and leaks no private material", async () => {
    const expected: Record<string, [string, Record<string, unknown>]> = {
      D_missing_validation: ["SEC-C01", { receiver: { validate_point: false } }],
      E_nonce_bias: ["SEC-N01", { signer: { nonce: "msb_zero", zero_msb_bits: 8 } }],
      F_vulnerable_build: ["SEC-F01", { timing: { build: "vuln" } }],
      G_weak_policy: ["SEC-V01", { verifier: { enforce_low_s: false, check_range: true } }],
    };
    const fixed = await startProfile("fixed");
    const fConf = (await fixed.app.inject({ method: "GET", url: "/config" })).json();
    expect(fConf.profile).toBe("fixed");
    expect(fConf.faults.disabled_controls).toEqual([]);
    for (const [profile, [control, section]] of Object.entries(expected)) {
      const t = await startProfile(profile as never);
      const conf = (await t.app.inject({ method: "GET", url: "/config" })).json();
      expect(conf.profile).toBe(profile);
      expect(conf.faults.disabled_controls).toEqual([control]); // exactly one control off per profile
      expect(conf.faults).toMatchObject(section);
      expect(JSON.stringify(conf)).not.toMatch(/relayer|privateKey|secret|"d":/i);
    }
  });

  test("SEC-C01 live over HTTP: off-curve order-2 point is an oracle on D_missing_validation, refused on fixed", async () => {
    const vuln = await startProfile("D_missing_validation");
    const fixed = await startProfile("fixed");

    const orderTwo = { x: 1n, y: 0n };
    const zEven = new Uint8Array(32); // d even → d·P = O → Z = 0…0
    const zOdd = p256EcdhX(3n, 1n, 0n); // d odd  → d·P = P → Z = 0…01
    const rightZ = (vuln.scalar & 1n) === 0n ? zEven : zOdd;
    const wrongZ = (vuln.scalar & 1n) === 0n ? zOdd : zEven;

    // Probe 1 — attacker does NOT even need a signed order: {} fails schema (INVALID_REQUEST) only if GCM passed.
    const rWrong = await vuln.app.inject({ method: "POST", url: "/orders", payload: { jwe: craftProbe(orderTwo, wrongZ, vuln.kid, {}) } });
    const rRight = await vuln.app.inject({ method: "POST", url: "/orders", payload: { jwe: craftProbe(orderTwo, rightZ, vuln.kid, {}) } });
    expect(rWrong.statusCode).toBe(400);
    expect(rWrong.json().code).toBe("ENVELOPE_REJECTED");
    expect(rRight.statusCode).toBe(422);
    expect(rRight.json().code).toBe("ORDER_REJECTED"); // decrypted! (post-parse refusal is uniform; still != ENVELOPE_REJECTED) → parity of receiver scalar learned

    // Probe 2 — with a genuine signed order inside: right Z → 202 Accepted, wrong Z → 400 ENVELOPE_REJECTED.
    const o = await makeOrder(vuln.cfg);
    const r202 = await vuln.app.inject({ method: "POST", url: "/orders", payload: { jwe: craftProbe(orderTwo, rightZ, vuln.kid, o.payload) } });
    expect(r202.statusCode).toBe(202);

    // Fixed profile: refuses the off-curve epk regardless of Z (even with the true scalar).
    const fRightZ = (fixed.scalar & 1n) === 0n ? zEven : zOdd;
    const fRes = await fixed.app.inject({ method: "POST", url: "/orders", payload: { jwe: craftProbe(orderTwo, fRightZ, fixed.kid, {}) } });
    expect(fRes.statusCode).toBe(400);
    expect(fRes.json().code).toBe("ENVELOPE_REJECTED");
  });

  test("SEC-V01 live over HTTP: high-s twin accepted by G_weak_policy backend (202), rejected by fixed (400), reverted on-chain", async () => {
    const vuln = await startProfile("G_weak_policy");
    const fixed = await startProfile("fixed");

    const o = await makeOrder(vuln.cfg);
    const malleable = { ...o.payload, signature: highSTwin(o.signature) };

    const rFixed = await fixed.app.inject({ method: "POST", url: "/orders", payload: { jwe: await seal(malleable, fixed.jwk, fixed.kid) } });
    expect(rFixed.statusCode).toBe(422);
    expect(rFixed.json().code).toBe("ORDER_REJECTED");

    const rVuln = await vuln.app.inject({ method: "POST", url: "/orders", payload: { jwe: await seal(malleable, vuln.jwk, vuln.kid) } });
    expect(rVuln.statusCode).toBe(202);

    // Honest scope: the backend accepted the high-s order, but SwapRouter on-chain uses OZ ECDSA (low-s),
    // so when the relayer simulates it, the order is rejected at the chain boundary.
    await approveRouter(vuln.cfg, OWNER_PK);
    const rpc = viemRelayRpc(vuln.cfg, privateKeyToAccount(RELAYER_PK));
    expect(await runOnce({ db: vuln.db.pool, rpc, cfg: vuln.cfg, workerId: "test-relayer", leaseMs: 30_000 })).toBe("rejected");
    const row = (await vuln.db.pool.query("SELECT status, reason FROM orders WHERE order_hash = $1", [rVuln.json().orderHash])).rows[0];
    expect(row.status).toBe("rejected");
  });

  test("SEC-N01 live via CLI: cliSubmit against E_nonce_bias produces biased nonces (8 MSB = 0); against fixed produces RFC6979", async () => {
    const vuln = await startProfile("E_nonce_bias");
    const fixed = await startProfile("fixed");

    const vUrl = await vuln.app.listen({ host: "127.0.0.1", port: 0 });
    const fUrl = await fixed.app.listen({ host: "127.0.0.1", port: 0 });
    await approveRouter(vuln.cfg, OWNER_PK);

    // Submit 4 orders via the CLI against the E_nonce_bias deployment; inspect the stored signatures. One order per
    // owner: only one live order may hold an order nonce at a time (advanceReceived rejects a second one) and every
    // account still sits at nonce 0 here, because nothing is relayed. The recovered k uses that order's own key.
    const acct = privateKeyToAccount(OWNER_PK);
    const owners: Hex[] = [OWNER_PK, OTHER_PK, ACCOUNT4_PK, ACCOUNT5_PK];
    for (let i = 0; i < 4; i++) {
      const pk = owners[i];
      const res = await cliSubmit({ apiUrl: vUrl, rpcUrl: vuln.cfg.rpcUrl, privateKey: pk, from: "LBA", amount: `${i + 1}` });
      expect(res.status).toBe("validated");
      const row = (await vuln.db.pool.query("SELECT payload FROM orders WHERE order_hash = $1", [res.orderHash])).rows[0];
      const { order, signature } = row.payload as { order: Record<string, string>; signature: Hex };
      const message = Object.fromEntries(
        Object.entries(order).map(([k, v]) => [k, ["amountIn", "minAmountOut", "nonce", "deadline"].includes(k) ? BigInt(v) : v]),
      );
      const digest = hashTypedData({ domain: orderDomain(vuln.cfg), types: orderTypes, primaryType: "SwapOrder", message: message as any });
      const { r, s } = parseSignature(signature);
      const k = (((BigInt(digest) + BigInt(r) * BigInt(pk)) * invN(BigInt(s))) % SECP256K1_N + SECP256K1_N) % SECP256K1_N;
      const kSmall = k < SECP256K1_N - k ? k : SECP256K1_N - k;
      expect(kSmall).toBeLessThan(2n ** 248n); // 8 MSBs are zero — Track E lattice input
    }

    // Against fixed: the signature matches viem's deterministic RFC6979 signature identically.
    const fRes = await cliSubmit({ apiUrl: fUrl, rpcUrl: fixed.cfg.rpcUrl, privateKey: OWNER_PK, from: "LBA", amount: "1" });
    const fRow = (await fixed.db.pool.query("SELECT payload FROM orders WHERE order_hash = $1", [fRes.orderHash])).rows[0];
    const { order, signature } = fRow.payload as { order: Record<string, string>; signature: Hex };
    const message = Object.fromEntries(
      Object.entries(order).map(([k, v]) => [k, ["amountIn", "minAmountOut", "nonce", "deadline"].includes(k) ? BigInt(v) : v]),
    );
    const expected = await acct.signTypedData({ domain: orderDomain(fixed.cfg), types: orderTypes, primaryType: "SwapOrder", message: message as any });
    expect(signature).toBe(expected);
  });
});
