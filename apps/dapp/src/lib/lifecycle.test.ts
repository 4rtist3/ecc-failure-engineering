import { describe, expect, it, vi } from "vitest";
import { isSuccess, pollOrder } from "./lifecycle.js";

describe("isSuccess", () => {
  it("202-style and in-flight statuses are not success", () => {
    for (const s of ["received", "validated", "submitted", "pending_unknown", "reverted", "rejected"])
      expect(isSuccess(s)).toBe(false);
    expect(isSuccess("confirmed")).toBe(true);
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

  it("pending_unknown is terminal and polled only once (no resubmit)", async () => {
    const fetchOrder = vi.fn(async () => "pending_unknown");
    const out: string[] = [];
    for await (const s of pollOrder(fetchOrder, "0xh", { sleep: async () => {} })) out.push(s);
    expect(out).toEqual(["pending_unknown"]);
    expect(fetchOrder).toHaveBeenCalledTimes(1);
  });
});
