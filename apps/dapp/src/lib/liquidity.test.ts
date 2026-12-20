import { describe, expect, it } from "vitest";
import { addArgs, addQuote, lpMinted, lpShareBps, poolOrder, poolOrderStrict, removeArgs, removeQuote } from "./liquidity.js";

describe("liquidity quotes", () => {
  it("addQuote keeps the pool ratio", () => {
    // reserveA:reserveB = 1:2 → amountB = 2 * amountA
    expect(addQuote(100n, 1000n, 2000n)).toBe(200n);
  });
  it("lpMinted matches the pool min formula", () => {
    // balanced add: amountA*supply/rA
    expect(lpMinted(100n, 200n, 1000n, 2000n, 500n)).toBe((100n * 500n) / 1000n);
  });
  it("removeQuote is proportional", () => {
    expect(removeQuote(250n, 500n, 1000n, 2000n)).toEqual({ amountA: 500n, amountB: 1000n });
  });

  it("removeQuote with zero supply returns zeros instead of dividing by zero", () => {
    expect(removeQuote(5n, 0n, 100n, 200n)).toEqual({ amountA: 0n, amountB: 0n });
    expect(lpMinted(1n, 1n, 0n, 0n, 0n)).toBe(0n);
    expect(() => addQuote(1n, 0n, 0n)).toThrow(RangeError);
  });
  it("add/remove args carry min amounts (1%) and the deadline the pool enforces", () => {
    expect(addArgs(1000n, 2000n, "0xTO", 999n)).toEqual([1000n, 2000n, 990n, 1980n, "0xTO", 999n]);
    expect(removeArgs(100n, 1000n, 2000n, 1000n, "0xTO", 999n)).toEqual([100n, 99n, 198n, "0xTO", 999n]);
  });
  it("poolOrder presents A/B in the pool's token0 order", () => {
    const A = { address: "0xa" }, B = { address: "0xB" };
    expect(poolOrder("0xb", [A, B])).toEqual([B, A]);
    expect(poolOrder("0xA", [A, B])).toEqual([A, B]);
    expect(poolOrder(undefined, [A, B])).toEqual([A, B]);
  });
  it("14B-54: poolOrderStrict never guesses the order — null until token0 has been read", () => {
    const A = { address: "0xa" }, B = { address: "0xB" };
    expect(poolOrderStrict(undefined, [A, B])).toBeNull();
    expect(poolOrderStrict("0xb", [A, B])).toEqual([B, A]);
    expect(poolOrderStrict("0xA", [A, B])).toEqual([A, B]);
  });
  it("lpShareBps is an integer basis-point share", () => {
    expect(lpShareBps(25n, 200n)).toBe(1250);
    expect(lpShareBps(1n, 0n)).toBe(0);
  });
});
