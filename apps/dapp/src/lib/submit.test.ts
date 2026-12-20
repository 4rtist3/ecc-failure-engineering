import { afterEach, describe, expect, it, vi } from "vitest";
import { PROTOCOL_ERROR, parseReceiverKey, replayVerdict, submissionOutcome, submitOrder } from "./submit.js";

const HASH = `0x${"ab".repeat(32)}`;
const OTHER = `0x${"cd".repeat(32)}`;

afterEach(() => vi.restoreAllMocks());

describe("submitOrder", () => {
  it("returns orderHash/status on 202", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ orderHash: HASH, status: "received" }), { status: 202 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({ ok: true, orderHash: HASH, status: "received" });
  });

  it("N01: a 202 whose body is not a 32-byte hash or a known status is a protocol error, never an order", async () => {
    for (const body of [{ orderHash: "0xaa", status: "received" }, { orderHash: HASH, status: "weird" }, { status: "received" }, {}]) {
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 202 })));
      const r = await submitOrder("http://x", "jwe");
      expect(r).toMatchObject({ ok: false, code: PROTOCOL_ERROR, status: 202 });
      expect((r as { message: string }).message).toMatch(/orderHash/);
    }
  });

  it("returns error code on rejection", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ code: "ORDER_REJECTED", message: "order rejected" }), { status: 422 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({ ok: false, code: "ORDER_REJECTED", status: 422, message: "order rejected" });
  });

  it("returns the 409 code/message for an already rejected order", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ code: "ORDER_ALREADY_REJECTED", message: "order already rejected; sign a new order" }), { status: 409 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({
      ok: false, code: "ORDER_ALREADY_REJECTED", status: 409, message: "order already rejected; sign a new order",
    });
  });
});

describe("parseReceiverKey (14B-60: never seal an order to a key the backend will refuse)", () => {
  const key = { kid: "k1", jwk: { kty: "EC", crv: "P-256", x: "AA", y: "BB" }, validUntil: null };
  it("accepts a P-256 key with base64url coordinates and no known end", () => {
    expect(parseReceiverKey(key)).toEqual(key);
    expect(parseReceiverKey({ ...key, validUntil: "2999-01-01T00:00:00Z" }).validUntil).toBe("2999-01-01T00:00:00Z");
  });
  it("refuses another curve, a non-base64url coordinate, an expired key and a malformed validity", () => {
    expect(() => parseReceiverKey({ ...key, jwk: { ...key.jwk, crv: "P-384" } })).toThrow(/P-256/);
    expect(() => parseReceiverKey({ ...key, jwk: { ...key.jwk, x: "AA==" } })).toThrow(/base64url/);
    expect(() => parseReceiverKey({ ...key, jwk: { ...key.jwk, y: 7 } })).toThrow(/base64url/);
    expect(() => parseReceiverKey({ ...key, validUntil: "2000-01-01T00:00:00Z" })).toThrow(/hết hạn/);
    expect(() => parseReceiverKey({ ...key, validUntil: "not-a-date" })).toThrow(/validUntil/);
    expect(() => parseReceiverKey(null)).toThrow(/receiver-key/);
  });
});

describe("submissionOutcome (L5: never present a terminal rejection as submitted)", () => {
  it("accepts a 202 whose status is not `rejected`", () => {
    for (const status of ["received", "validated", "submitted", "pending_unknown", "confirmed", "reverted"]) {
      expect(submissionOutcome({ ok: true, orderHash: HASH, status })).toEqual({ accepted: true, orderHash: HASH, status });
    }
  });

  it("N01: a 202 whose hash is not the digest of the signed order says nothing about our order", () => {
    const out = submissionOutcome({ ok: true, orderHash: OTHER, status: "received" }, HASH);
    expect(out).toMatchObject({ accepted: false, retryable: true });
    expect((out as { message: string }).message).toContain(OTHER);
    // …and the matching digest is accepted, whatever the case of the hex
    expect(submissionOutcome({ ok: true, orderHash: HASH.toUpperCase().replace("0X", "0x"), status: "received" }, HASH)).toMatchObject({ accepted: true });
  });

  it("a 202 carrying `rejected` is not accepted and cannot be retried", () => {
    const out = submissionOutcome({ ok: true, orderHash: HASH, status: "rejected" });
    expect(out.accepted).toBe(false);
    expect(out).toMatchObject({ retryable: false });
    // N09: the promise is limited to the backend's retention window, not "forever"
    expect((out as { message: string }).message).toMatch(/ký một lệnh mới/i);
    expect((out as { message: string }).message).toMatch(/7 ngày/);
  });

  it("a 409 ORDER_ALREADY_REJECTED is not accepted and cannot be retried", () => {
    const out = submissionOutcome({ ok: false, code: "ORDER_ALREADY_REJECTED", status: 409, message: "order already rejected; sign a new order" });
    expect(out).toMatchObject({ accepted: false, retryable: false });
    expect((out as { message: string }).message).toMatch(/ký một lệnh mới/i);
  });

  it("N02: a 5xx may have happened AFTER the order was stored — say 'unknown', never 'not received'", () => {
    const out = submissionOutcome({ ok: false, code: "TEMPORARILY_UNAVAILABLE", status: 500, message: "x" });
    expect(out).toMatchObject({ accepted: false, retryable: true });
    const msg = (out as { message: string }).message;
    expect(msg).toMatch(/500/);
    expect(msg).toMatch(/chưa rõ/i);
    expect(msg).toMatch(/idempotent/i);
    expect(msg).not.toMatch(/chưa được nhận/i);
  });

  it("a malformed 202 stays retryable and never claims the order was accepted", () => {
    const out = submissionOutcome({ ok: false, code: PROTOCOL_ERROR, status: 202, message: "body không hợp lệ" });
    expect(out).toMatchObject({ accepted: false, retryable: true });
    expect((out as { message: string }).message).toMatch(/không thể khẳng định/i);
  });
});

describe("replayVerdict (SEC-L01 demo step: the SAME signed order sent a second time)", () => {
  it("the same order hash is the only good answer: idempotent, no second order", () => {
    expect(replayVerdict({ ok: true, orderHash: HASH, status: "confirmed" }, HASH))
      .toEqual({ state: "same", note: expect.stringMatching(/idempotent/i) });
  });

  it("a different hash is a broken idempotency contract, never success", () => {
    const v = replayVerdict({ ok: true, orderHash: OTHER, status: "received" }, HASH);
    expect(v.state).toBe("other");
    expect(v.note).toContain(OTHER);
  });

  it("a terminal refusal (409, or a 202 carrying `rejected`) is `refused`, not something to retry", () => {
    expect(replayVerdict({ ok: false, code: "ORDER_ALREADY_REJECTED", status: 409, message: "x" }, HASH).state).toBe("refused");
    expect(replayVerdict({ ok: true, orderHash: HASH, status: "rejected" }, HASH).state).toBe("refused");
  });

  it("a transport failure or a malformed body says nothing about idempotency", () => {
    expect(replayVerdict({ ok: false, code: "TEMPORARILY_UNAVAILABLE", status: 500, message: "x" }, HASH).state).toBe("error");
    expect(replayVerdict({ ok: false, code: PROTOCOL_ERROR, status: 202, message: "x" }, HASH).state).toBe("error");
  });
});
