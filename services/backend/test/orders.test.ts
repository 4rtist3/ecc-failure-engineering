import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JWK } from "jose";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { makeClient } from "../src/chain.js";
import { loadConfig, type AppConfig } from "../src/config.js";
import { generateReceiverKey } from "../src/keys/receiverKeys.js";
import { freshDb, type TestDb } from "./helpers/db.js";
import { makeOrder, seal } from "./helpers/orders.js";
import { publicKeyOf } from "./helpers/receiverKeys.js";

let db: TestDb;
let cfg: AppConfig;
let app: ReturnType<typeof buildApp>;
let jwk: JWK;
let kid: string;

beforeEach(async () => {
  db = await freshDb();
  cfg = { ...loadConfig(), secretsDir: mkdtempSync(join(tmpdir(), "ecclab-secrets-")) };
  ({ kid } = await generateReceiverKey(db.pool, cfg.secretsDir, new Date()));
  jwk = (await publicKeyOf(db.pool, kid))!;
  app = buildApp({ cfg, client: makeClient(cfg), db: db.pool });
  await app.ready();
});
afterEach(async () => {
  await app.close();
  await db.close();
});

const post = (jwe: unknown) => app.inject({ method: "POST", url: "/orders", payload: { jwe } });
const count = async (table: string) => (await db.pool.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n;

describe("POST /orders", () => {
  test("API01_valid_order_202_validated", async () => {
    const o = await makeOrder(cfg);
    const r = await post(await seal(o.payload, jwk, kid));
    expect(r.statusCode).toBe(202);
    expect(r.json()).toMatchObject({ status: "validated" });
    expect(r.json().orderHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(await count("relay_jobs")).toBe(1);
  });

  test("API09_bad_signature_ORDER_REJECTED_no_job", async () => {
    const o = await makeOrder(cfg);
    const forged = { ...o.payload, order: { ...o.order, recipient: "0x000000000000000000000000000000000000dEaD" } };
    const r = await post(await seal(forged, jwk, kid));
    expect(r.statusCode).toBe(422);
    expect(r.json().code).toBe("ORDER_REJECTED");
    expect(await count("relay_jobs")).toBe(0);
    expect(await count("orders")).toBe(0);
  });

  test.each([
    ["number", { amountIn: 1000 }],
    ["negative", { amountIn: "-1" }],
    ["float", { amountIn: "1.5" }],
    ["overflow", { amountIn: (2n ** 256n).toString() }],
    ["bad address", { recipient: "0x1234" }],
  ])("API07_bad_numbers_%s", async (_n, over) => {
    const o = await makeOrder(cfg);
    const bad = { ...o.payload, order: { ...o.order, ...over } };
    const r = await post(await seal(bad, jwk, kid));
    expect(r.statusCode).toBe(422); // post-parse failures are uniform (ORDER_REJECTED)
    expect(r.json().code).toBe("ORDER_REJECTED");
    expect(await count("relay_jobs")).toBe(0);
  });

  test("API10_twenty_concurrent_same_order", async () => {
    const o = await makeOrder(cfg);
    const jwes = await Promise.all(Array.from({ length: 20 }, () => seal(o.payload, jwk, kid)));
    expect(new Set(jwes).size).toBe(20);
    const rs = await Promise.all(jwes.map(post));
    expect(rs.every((r) => r.statusCode === 202)).toBe(true);
    expect(new Set(rs.map((r) => r.json().orderHash)).size).toBe(1);
    expect(await count("orders")).toBe(1);
    expect(await count("relay_jobs")).toBe(1);
  });

  test("API14_resubmit_returns_existing_status", async () => {
    const o = await makeOrder(cfg);
    const a = await post(await seal(o.payload, jwk, kid));
    await db.pool.query("UPDATE orders SET status = 'submitted'");
    const b = await post(await seal(o.payload, jwk, kid));
    expect(b.statusCode).toBe(202);
    expect(b.json()).toEqual({ orderHash: a.json().orderHash, status: "submitted" });
    expect(await count("relay_jobs")).toBe(1);
  });

  test("L5_resubmit_of_a_rejected_order_is_409_not_a_fake_202", async () => {
    const o = await makeOrder(cfg, { nonce: "99" }); // Router nonce is 0 → rejected on the first pass
    const a = await post(await seal(o.payload, jwk, kid));
    expect(a.statusCode).toBe(202);
    expect(a.json().status).toBe("rejected");
    // the same signed order can never run again (idempotent by orderHash, only `validated` gets a job)
    const b = await post(await seal(o.payload, jwk, kid));
    expect(b.statusCode).toBe(409);
    expect(b.json().code).toBe("ORDER_ALREADY_REJECTED");
    expect(b.json().message).toMatch(/sign a new order/);
    expect(await count("orders")).toBe(1);
    expect(await count("relay_jobs")).toBe(0);
  });

  test("wrong_nonce_rejected", async () => {
    const o = await makeOrder(cfg, { nonce: "99" });
    const r = await post(await seal(o.payload, jwk, kid));
    expect(r.statusCode).toBe(202);
    expect(r.json().status).toBe("rejected");
    expect(await count("relay_jobs")).toBe(0);
  });

  test("expired_rejected", async () => {
    const o = await makeOrder(cfg, { deadline: "1" });
    const r = await post(await seal(o.payload, jwk, kid));
    expect(r.json().status).toBe("rejected");
    expect(await count("relay_jobs")).toBe(0);
  });

  test("wrong_pair_rejected", async () => {
    const o = await makeOrder(cfg, { tokenOut: cfg.tokenA.address });
    const r = await post(await seal(o.payload, jwk, kid));
    expect(r.statusCode).toBe(422);
    expect(r.json().code).toBe("ORDER_REJECTED");
  });

  test("envelope_errors_share_one_public_message", async () => {
    const o = await makeOrder(cfg);
    const good = await seal(o.payload, jwk, kid);
    const tampered = good.slice(0, -2) + (good.endsWith("A") ? "BB" : "AA");
    const unknownKid = await seal(o.payload, jwk, "rx-unknown");
    const bodies = [];
    for (const j of [tampered, unknownKid, "a.b.c.d.e"]) {
      const r = await post(j);
      expect(r.statusCode).toBe(400);
      bodies.push({ code: r.json().code, message: r.json().message });
    }
    expect(new Set(bodies.map((b) => JSON.stringify(b))).size).toBe(1);
    expect(bodies[0].code).toBe("ENVELOPE_REJECTED");
  });

  test("non_string_jwe_is_invalid_request", async () => {
    for (const body of [{ jwe: { x: 1 } }, { jwe: 5 }, {}, []]) {
      const r = await app.inject({ method: "POST", url: "/orders", payload: body as any });
      expect(r.statusCode).toBe(400);
      expect(r.json().code).toBe("INVALID_REQUEST");
    }
  });
});
