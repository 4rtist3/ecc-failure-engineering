import { describe, expect, it } from "vitest";
import { addQuote, lpMinted, removeQuote } from "./liquidity.js";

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
});
