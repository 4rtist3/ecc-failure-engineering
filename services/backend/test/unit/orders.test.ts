import { beforeEach, describe, expect, test, vi } from "vitest";

const m = vi.hoisted(() => ({
  decrypt: vi.fn(),
  validate: vi.fn(),
  insert: vi.fn(),
  advance: vi.fn(),
}));
vi.mock("../../src/envelope/decrypt.js", () => ({ decryptEnvelope: m.decrypt, decryptEnvelopeLegacy: m.decrypt }));
vi.mock("../../src/orders/validate.js", () => ({ validatePayload: m.validate }));
vi.mock("../../src/db/orders.js", () => ({ insertOrder: m.insert, transition: vi.fn(), getOrderById: vi.fn() }));
vi.mock("../../src/keys/receiverKeys.js", () => ({ resolveDecryptionKey: vi.fn(), resolveReceiverPrivateJwk: vi.fn() }));

import { buildApp } from "../../src/api/app.js";

const cfg: any = { faults: { receiver: { validate_point: true } }, chainId: 1, router: "0x" + "1".repeat(40), secretsDir: "/x" };
const okEnv = { ok: true, payload: { p: 1 } };
const okVal = { ok: true, orderHash: "0x" + "a".repeat(64), owner: "0x" + "2".repeat(40), order: { nonce: 1n, deadline: 9n } };
const client = { getBlock: async () => { throw new Error("rpc"); }, readContract: async () => 0n } as any;

async function post(jwe: unknown) {
  const app = buildApp({ cfg, client, db: { query: async () => ({ rows: [], rowCount: 0 }) } as any, rateLimit: { capacity: 1000, windowMs: 1000 } });
  const r = await app.inject({ method: "POST", url: "/orders", payload: { jwe } });
  await app.close();
  return { status: r.statusCode, body: r.json() };
}

beforeEach(() => {
  Object.values(m).forEach((f) => f.mockReset());
  m.decrypt.mockResolvedValue(okEnv);
  m.validate.mockResolvedValue(okVal);
  m.insert.mockResolvedValue({ id: 1, inserted: true, status: "received" });
});

describe("post-parse error uniformity", () => {
  test("post_parse_failures_return_uniform_code", async () => {
    const causes: Array<[string, () => void]> = [
      ["schema", () => m.validate.mockResolvedValue({ ok: false, code: "INVALID_REQUEST", reason: "schema" })],
      ["pair", () => m.validate.mockResolvedValue({ ok: false, code: "ORDER_REJECTED", reason: "pair" })],
      ["signature_policy", () => m.validate.mockResolvedValue({ ok: false, code: "ORDER_REJECTED", reason: "signature_policy" })],
      ["validate_throws", () => m.validate.mockRejectedValue(new Error("boom"))],
    ];
    const seen = new Set<string>();
    for (const [name, arrange] of causes) {
      m.validate.mockResolvedValue(okVal);
      m.insert.mockResolvedValue({ id: 1, inserted: true, status: "received" });
      arrange();
      const r = await post("a.b.c.d.e");
      seen.add(JSON.stringify({ s: r.status, c: r.body.code, m: r.body.message }));
      expect(r.body.code, name).toBe("ORDER_REJECTED");
      expect(JSON.stringify(r.body)).not.toMatch(/schema|pair|boom|db down|signature_policy/);
    }
    expect(seen.size).toBe(1);
  });

  test("storage_throw_before_any_state_change_is_500_not_422", async () => {
    m.insert.mockRejectedValue(new Error("db down postgres://u:pw@h/db"));
    const r = await post("a.b.c.d.e");
    expect(r.status).toBe(500);
    expect(r.body.code).toBe("TEMPORARILY_UNAVAILABLE");
    expect(JSON.stringify(r.body)).not.toMatch(/db down|postgres/);
  });

  test("insert_ok_then_advance_throws_is_not_reported_rejected", async () => {
    // insert succeeds; the chain check path throws from the DB (getOrderById after a lost transition)
    m.insert.mockResolvedValue({ id: 1, inserted: true, status: "received" });
    const c: any = { getBlock: async () => ({ timestamp: 1n }), readContract: async () => 1n }; // nonce 1 == order nonce 1
    const app = buildApp({ cfg, client: c, db: { query: async () => { throw new Error("db down"); } } as any });
    const r = await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a.b.c.d.e" } });
    await app.close();
    expect(r.statusCode).toBe(500);
    expect(r.json().code).not.toBe("ORDER_REJECTED");
  });

  test("envelope_and_body_errors_stay_distinct_from_post_parse", async () => {
    m.decrypt.mockResolvedValue({ ok: false, reason: "tag" });
    const env = await post("a.b.c.d.e");
    expect(env).toMatchObject({ status: 400, body: { code: "ENVELOPE_REJECTED" } });
    const notString = await post(5);
    expect(notString).toMatchObject({ status: 400, body: { code: "INVALID_REQUEST" } });
  });

  test("accepted_order_still_202_when_rpc_flaky", async () => {
    const r = await post("a.b.c.d.e");
    expect(r).toMatchObject({ status: 202, body: { status: "received" } });
  });
});
