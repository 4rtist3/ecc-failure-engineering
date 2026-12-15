import { expect, test } from "vitest";
import { Writable } from "node:stream";
import { createTelemetry, redactSecrets, REDACTED } from "../../src/telemetry.js";

const PK = "0x" + "ab".repeat(32);

test("telemetry_redacts_secret_fields", () => {
  const out = redactSecrets({
    request_id: "r1",
    privateKey: PK,
    relayer_key: "k",
    jwt: "eyJhbGciOi.eyJzdWIi.sig",
    password: "hunter2",
    DB_PASSWORD: "pw",
    api_token: "tok",
    headers: { Authorization: "Bearer abc.def", "x-trace": "ok" },
    nested: { client_secret: "s", fine: 1, list: [{ token: "t", n: 2 }] },
    note: `sent with Bearer abc123 and key ${PK}`,
    postgres: "postgres://ecclab:ecclab@db:5432/ecclab",
  }) as any;
  expect(out.privateKey).toBe(REDACTED);
  expect(out.relayer_key).toBe(REDACTED);
  expect(out.jwt).toBe(REDACTED);
  expect(out.password).toBe(REDACTED);
  expect(out.DB_PASSWORD).toBe(REDACTED);
  expect(out.api_token).toBe(REDACTED);
  expect(out.headers.Authorization).toBe(REDACTED);
  expect(out.headers["x-trace"]).toBe("ok");
  expect(out.nested.client_secret).toBe(REDACTED);
  expect(out.nested.fine).toBe(1);
  expect(out.nested.list[0]).toEqual({ token: REDACTED, n: 2 });
  expect(out.note).not.toContain("abc123");
  expect(out.note).not.toContain(PK);
  expect(out.postgres).not.toContain("ecclab:ecclab");
  expect(out.request_id).toBe("r1");
});

test("redaction survives cycles and non-plain values", () => {
  const a: any = { x: 1 };
  a.self = a;
  expect(() => redactSecrets(a)).not.toThrow();
  expect(redactSecrets(new Error("boom") as any)).toBeDefined();
});

test("telemetry_records_ids", () => {
  const lines: string[] = [];
  const sink = new Writable({ write(c, _e, cb) { lines.push(c.toString()); cb(); } });
  const t = createTelemetry(sink);
  t.record({ request_id: "req-1", order_hash: "0x" + "11".repeat(32), tx_hash: "0x" + "22".repeat(32), test_result: "pass", token: "leak" });
  const rec = JSON.parse(lines[0]);
  expect(rec.request_id).toBe("req-1");
  expect(rec.order_hash).toBe("0x" + "11".repeat(32));
  expect(rec.tx_hash).toBe("0x" + "22".repeat(32));
  expect(rec.test_result).toBe("pass");
  expect(rec.token).toBe(REDACTED);
  expect(typeof rec.ts).toBe("string");
  expect(lines[0]).not.toContain("leak");
});
