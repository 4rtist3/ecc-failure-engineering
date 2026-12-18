import { afterEach, describe, expect, it, vi } from "vitest";
import { submissionOutcome, submitOrder } from "./submit.js";

afterEach(() => vi.restoreAllMocks());

describe("submitOrder", () => {
  it("returns orderHash/status on 202", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ orderHash: "0xaa", status: "received" }), { status: 202 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({ ok: true, orderHash: "0xaa", status: "received" });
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

describe("submissionOutcome (L5: never present a terminal rejection as submitted)", () => {
  it("accepts a 202 whose status is not terminal", () => {
    for (const status of ["received", "validated", "submitted", "pending_unknown", "confirmed", "reverted"]) {
      expect(submissionOutcome({ ok: true, orderHash: "0xaa", status })).toEqual({ accepted: true, orderHash: "0xaa", status });
    }
  });

  it("a 202 carrying `rejected` is not accepted and cannot be retried", () => {
    const out = submissionOutcome({ ok: true, orderHash: "0xaa", status: "rejected" });
    expect(out.accepted).toBe(false);
    expect(out).toMatchObject({ retryable: false });
    expect((out as { message: string }).message).toMatch(/ký một lệnh mới/i);
  });

  it("a 409 ORDER_ALREADY_REJECTED is not accepted and cannot be retried", () => {
    const out = submissionOutcome({ ok: false, code: "ORDER_ALREADY_REJECTED", status: 409, message: "order already rejected; sign a new order" });
    expect(out).toMatchObject({ accepted: false, retryable: false });
    expect((out as { message: string }).message).toMatch(/ký một lệnh mới/i);
  });

  it("a transport/other refusal stays retryable", () => {
    const out = submissionOutcome({ ok: false, code: "TEMPORARILY_UNAVAILABLE", status: 500, message: "x" });
    expect(out).toMatchObject({ accepted: false, retryable: true });
    expect((out as { message: string }).message).toMatch(/500/);
  });
});
