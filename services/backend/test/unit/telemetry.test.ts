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

test("redacts PEM private key blocks under benign keys", () => {
  const pem = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFAKEFAKEFAKE\n-----END EC PRIVATE KEY-----";
  const out = redactSecrets({ note: `failed: ${pem} done`, message: pem }) as any;
  expect(JSON.stringify(out)).not.toContain("FAKEFAKE");
  expect(out.note).toContain(REDACTED);
});

test("redacts camelCase secret key names even with short non-hex values", () => {
  const out = redactSecrets({ relayerKey: "abc", accessKey: "k1", deployerKey: "x", encKey: "y", dbPass: "p", order_hash: "0x" + "11".repeat(32), requestId: "r" }) as any;
  for (const k of ["relayerKey", "accessKey", "deployerKey", "encKey", "dbPass"]) expect(out[k]).toBe(REDACTED);
  expect(out.order_hash).toBe("0x" + "11".repeat(32));
  expect(out.requestId).toBe("r");
});

test("redacts Buffer / typed-array bytes under benign keys", () => {
  const out = redactSecrets({ blob: new Uint8Array([201, 202, 203, 204]), buf: Buffer.from([205, 206]) }) as any;
  expect(out.blob).toBe(REDACTED);
  expect(out.buf).toBe(REDACTED);
  expect(JSON.stringify(out)).not.toMatch(/20[1-6]/);
});
