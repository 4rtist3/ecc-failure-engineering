import { describe, expect, it } from "vitest";
import { createQuoter } from "./quote.js";

const delay = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe("createQuoter", () => {
  it("ignores an out-of-order stale response (UI07)", async () => {
    const fetchFn = async (p: { id: string }) => {
      await delay(p.id === "A" ? 40 : 5); // A slow, B fast
      return { amountOut: p.id === "A" ? "111" : "222", blockNumber: "9" };
    };
    const q = createQuoter(fetchFn);
    const pA = q.request({ id: "A" }); // seq 1
    const pB = q.request({ id: "B" }); // seq 2
    const [rA, rB] = await Promise.all([pA, pB]);
    expect(rB).toEqual({ amountOut: 222n, blockNumber: 9n }); // newest applied
    expect(rA).toBeNull(); // stale, dropped
  });

  it("applies a lone request", async () => {
    const q = createQuoter(async () => ({ amountOut: "5", blockNumber: "1" }));
    expect(await q.request({ id: "x" })).toEqual({ amountOut: 5n, blockNumber: 1n });
  });
});
