import { describe, expect, it } from "vitest";
import { formatUnits, minAmountOut, parseUnits } from "./amount.js";

describe("parseUnits", () => {
  it("parses decimals as integer base units", () => {
    expect(parseUnits("1.5", 18)).toBe(1_500_000_000_000_000_000n);
    expect(parseUnits("1000000", 6)).toBe(1_000_000_000_000n);
    expect(parseUnits("0.000001", 6)).toBe(1n);
  });
  it("rejects empty, negative, scientific, junk, too many decimals", () => {
    for (const bad of ["", "-1", "1e3", "0.1234567", "abc", "1.2.3", " ", "1."])
      expect(() => parseUnits(bad, 6)).toThrow(RangeError);
  });
});

describe("formatUnits", () => {
  it("round-trips with parseUnits", () => {
    expect(formatUnits(1_500_000_000_000_000_000n, 18)).toBe("1.5");
    expect(formatUnits(1_000_000n, 6)).toBe("1");
  });
});

describe("minAmountOut", () => {
  it("applies slippage bps as integer", () => {
    expect(minAmountOut(1000n, 50)).toBe(995n);
    expect(minAmountOut(1_000_000n, 100)).toBe(990_000n);
    expect(minAmountOut(1000n, 0)).toBe(1000n);
  });
  it("rejects out-of-range bps", () => {
    expect(() => minAmountOut(1000n, -1)).toThrow(RangeError);
    expect(() => minAmountOut(1000n, 10001)).toThrow(RangeError);
  });
});
