import { describe, expect, it, vi } from "vitest";
import { MAX_POLL_ATTEMPTS, ORDER_STATUSES, STATUS_VIEW, isSuccess, pollOrder } from "./lifecycle.js";

describe("isSuccess", () => {
  it("202-style and in-flight statuses are not success", () => {
    for (const s of ["received", "validated", "submitted", "pending_unknown", "reverted", "rejected"])
      expect(isSuccess(s)).toBe(false);
    expect(isSuccess("confirmed")).toBe(true);
  });
  it("the status list is exactly what the UI knows how to render (a 202 carrying anything else is a protocol error)", () => {
    expect(ORDER_STATUSES).toEqual(["received", "validated", "submitted", "confirmed", "reverted", "rejected", "pending_unknown"]);
  });
});

describe("pollOrder", () => {
  it("backs off and stops on a terminal status", async () => {
    const seq = ["submitted", "submitted", "confirmed"];
    let i = 0;
    const delays: number[] = [];
    const sleep = vi.fn(async (ms: number) => { delays.push(ms); });
    const out: string[] = [];
    for await (const s of pollOrder(async () => seq[i++], "0xh", { baseMs: 100, maxMs: 400, sleep }))
      out.push(s);
    expect(out).toEqual(["submitted", "submitted", "confirmed"]);
    expect(delays).toEqual([100, 200]); // backoff, no sleep after terminal
  });

  it("N02: pending_unknown is NOT terminal — the backend settles it from chain facts, so the poller keeps reading", async () => {
    expect(STATUS_VIEW.pending_unknown.terminal).toBe(false);
    expect(STATUS_VIEW.pending_unknown.success).toBe(false);
    const seq = ["pending_unknown", "pending_unknown", "submitted", "confirmed"];
    let i = 0;
    const fetchOrder = vi.fn(async () => seq[i++]);
    const out: string[] = [];
    for await (const s of pollOrder(fetchOrder, "0xh", { baseMs: 1, maxMs: 2, sleep: async () => {} })) out.push(s);
    expect(out).toEqual(["pending_unknown", "pending_unknown", "submitted", "confirmed"]);
    expect(fetchOrder).toHaveBeenCalledTimes(4); // it only ever GETs: nothing is re-sent
  });

  it("stops on the terminal failures too (reverted / rejected)", async () => {
    for (const terminal of ["reverted", "rejected"]) {
      const fetchOrder = vi.fn(async () => terminal);
      const out: string[] = [];
      for await (const s of pollOrder(fetchOrder, "0xh", { sleep: async () => {} })) out.push(s);
      expect(out).toEqual([terminal]);
      expect(fetchOrder).toHaveBeenCalledTimes(1);
    }
  });

  it("stops at its horizon instead of polling a never-settling order for the life of the tab", async () => {
    const fetchOrder = vi.fn(async () => "pending_unknown");
    const out: string[] = [];
    for await (const s of pollOrder(fetchOrder, "0xh", { baseMs: 1, maxMs: 2, maxAttempts: 3, sleep: async () => {} })) out.push(s);
    expect(out).toEqual(["pending_unknown", "pending_unknown", "pending_unknown"]);
    expect(fetchOrder).toHaveBeenCalledTimes(3);
  });

  it("the default horizon is MAX_POLL_ATTEMPTS reads (about 26 minutes at the default backoff)", async () => {
    const fetchOrder = vi.fn(async () => "submitted");
    let sleeps = 0;
    for await (const _ of pollOrder(fetchOrder, "0xh", { sleep: async () => { sleeps++; } })) { /* drain */ }
    expect(fetchOrder).toHaveBeenCalledTimes(MAX_POLL_ATTEMPTS);
    expect(sleeps).toBe(MAX_POLL_ATTEMPTS - 1); // no sleep after the last read
  });
});
