import { Writable } from "node:stream";
import { beforeEach, expect, test, vi } from "vitest";

const m = vi.hoisted(() => ({ decrypt: vi.fn(), validate: vi.fn(), insert: vi.fn() }));
vi.mock("../../src/envelope/decrypt.js", () => ({ decryptEnvelope: m.decrypt, decryptEnvelopeLegacy: m.decrypt }));
vi.mock("../../src/orders/validate.js", () => ({ validatePayload: m.validate }));
vi.mock("../../src/db/orders.js", () => ({ insertOrder: m.insert, transition: async () => true, getOrderById: async () => ({ status: "validated" }) }));
vi.mock("../../src/keys/receiverKeys.js", () => ({ resolveDecryptionKey: vi.fn(), resolveReceiverPrivateJwk: vi.fn() }));
vi.mock("../../src/db/jobs.js", () => ({ enqueue: async () => {} }));

import { buildApp } from "../../src/api/app.js";
import { reconcile } from "../../src/relayer/reconcile.js";
import { createTelemetry } from "../../src/telemetry.js";

const PK = "0x" + "ab".repeat(32);
const HASH = "0x" + "c".repeat(64);
const cfg: any = { faults: { receiver: { validate_point: true } }, chainId: 1, router: "0x" + "1".repeat(40), secretsDir: "/x", genesisHash: "0x" + "9".repeat(64) };
const sink = () => {
  const lines: any[] = [];
  const raw: string[] = [];
  const stream = new Writable({ write(c, _e, cb) { raw.push(c.toString()); lines.push(JSON.parse(c.toString())); cb(); } });
  return { lines, raw, telemetry: createTelemetry(stream) };
};
const db: any = { query: async () => ({ rows: [], rowCount: 1 }) };
const client: any = { getBlock: async () => ({ timestamp: 1n }), readContract: async () => 0n };

beforeEach(() => {
  Object.values(m).forEach((f) => f.mockReset());
  m.decrypt.mockResolvedValue({ ok: true, payload: {} });
  m.validate.mockResolvedValue({ ok: true, orderHash: HASH, owner: "0x" + "2".repeat(40), order: { nonce: 0n, deadline: 9n } });
  m.insert.mockResolvedValue({ id: 1, inserted: true, status: "received" });
});

test("api_events_go_through_redactor", async () => {
  const s = sink();
  const app = buildApp({ cfg, client, db, telemetry: s.telemetry });
  m.decrypt.mockResolvedValueOnce({ ok: false, reason: `bad key ${PK} Bearer abc123` });
  await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a.b.c.d.e" } });
  await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a.b.c.d.e" } });
  await app.close();
  const refused = s.lines.find((l) => l.event === "order_refused");
  expect(refused.request_id).toBeTruthy();
  expect(refused.reason).toContain("[REDACTED]");
  expect(s.raw.join("")).not.toContain(PK);
  expect(s.raw.join("")).not.toContain("abc123");
  const ok = s.lines.find((l) => l.event === "order_accepted");
  expect(ok.order_hash).toBe(HASH); // public identifier kept
  const req = s.lines.filter((l) => l.event === "request");
  expect(req.map((l) => [l.route, l.status])).toEqual([["/orders", 400], ["/orders", 202]]);
});

test("relayer_events_go_through_redactor", async () => {
  const s = sink();
  const TX = "0x" + "d".repeat(64);
  const rpc: any = {
    getGenesisHash: async () => cfg.genesisHash,
    getTransactionReceipt: async () => ({ status: "success" }),
  };
  const rdb: any = {
    query: async (sql: string) =>
      /JOIN LATERAL/.test(sql)
        ? { rows: [{ id: 7, txHash: TX, raw: "0x" + "e".repeat(64), gasNonce: 0, genesis: cfg.genesisHash.toLowerCase() }] }
        : { rows: [], rowCount: 1 },
  };
  await reconcile({ db: rdb, rpc, cfg, telemetry: s.telemetry });
  const ev = s.lines.find((l) => l.event === "tx_settled");
  expect(ev).toMatchObject({ tx_hash: TX, test_result: "confirmed" });
  expect(s.raw.join("")).not.toContain("e".repeat(64)); // raw tx never emitted
});
