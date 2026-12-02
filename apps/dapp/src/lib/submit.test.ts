import { afterEach, describe, expect, it, vi } from "vitest";
import { submitOrder } from "./submit.js";

afterEach(() => vi.restoreAllMocks());

describe("submitOrder", () => {
  it("returns orderHash/status on 202", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ orderHash: "0xaa", status: "received" }), { status: 202 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({ ok: true, orderHash: "0xaa", status: "received" });
  });
  it("returns error code on rejection", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ code: "ORDER_REJECTED" }), { status: 422 })));
    expect(await submitOrder("http://x", "jwe")).toEqual({ ok: false, code: "ORDER_REJECTED", status: 422 });
  });
});
