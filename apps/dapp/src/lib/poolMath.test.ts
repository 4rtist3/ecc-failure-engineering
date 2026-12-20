import { describe, expect, it } from "vitest";
import { amountOut, curvePoints, fixed, priceImpactPct, spotPrice } from "./poolMath.js";

// Reservoir: 100_000 LBA (18 dec) / 200_000 LBB (6 dec) — the seed pool.
const R0 = 100_000n * 10n ** 18n, R1 = 200_000n * 10n ** 6n;

describe("poolMath (mirrors PoolMath.sol, display only)", () => {
  it("amountOut = withFee*rOut / (rIn*1000 + withFee), withFee = in*997, rounded down", () => {
    const out = amountOut(1n * 10n ** 18n, R0, R1)!; // 1 LBA
    const withFee = 1n * 10n ** 18n * 997n;
    expect(out).toBe((withFee * R1) / (R0 * 1000n + withFee));
    expect(out).toBeGreaterThan(1_990_000n); // ≈ 1.99 LBB (mid 2, 0.3% fee + impact of 1/100 000)
    expect(out).toBeLessThan(2_000_000n);
    const ten = amountOut(10n * 10n ** 18n, R0, R1)!;
    expect(ten).toBeGreaterThan(19_900_000n); // ≈ 19.94 LBB
    expect(ten).toBeLessThan(20_000_000n);
    expect(amountOut(0n, R0, R1)).toBeNull();
    expect(amountOut(1n, 0n, R1)).toBeNull();
  });

  it("spot price is in human units (respects decimals) and symmetric", () => {
    const p = spotPrice(R0, R1, 18, 6);
    expect(p).toBeCloseTo(2, 6); // 1 LBA ≈ 2 LBB
    expect(spotPrice(R1, R0, 6, 18)).toBeCloseTo(0.5, 6);
    expect(spotPrice(0n, R1, 18, 6)).toBe(0);
  });

  it("price impact is Δ/(R+Δ) in percent", () => {
    expect(priceImpactPct(R0 / 100n, R0)).toBeCloseTo(0.9901, 3);
    expect(priceImpactPct(0n, R0)).toBe(0);
  });

  it("the curve is x·y = k, monotone decreasing, from 0.2·r0 to 5·r0", () => {
    const pts = curvePoints(R0, R1, 40);
    expect(pts).toHaveLength(40);
    expect(pts[0].x).toBe(R0 * 20n / 100n);
    expect(pts[39].x).toBe(R0 * 500n / 100n);
    for (let i = 1; i < pts.length; i++) {
      expect(pts[i].x).toBeGreaterThan(pts[i - 1].x);
      expect(pts[i].y).toBeLessThan(pts[i - 1].y);
    }
    // every point sits on the curve (integer division → within one unit of k)
    const k = R0 * R1;
    for (const p of pts) expect(k / p.x - p.y).toBeLessThan(2n);
    expect(curvePoints(0n, R1)).toEqual([]);
  });

  it("N10: a pool of a few base units yields fewer (or no) points instead of throwing (k/x with x = 0)", () => {
    // samples that round to x = 0 (k/x would throw) or to y = 0 are dropped; what is left may be degenerate
    expect(curvePoints(2n, 1n, 2)).toEqual([]); // x = 0, then x = 10 → y = 2/10 = 0
    expect(curvePoints(1n, 1n, 2)).toEqual([]);
    expect(curvePoints(3n, 5n, 1)).toEqual([]); // n < 2
    expect(curvePoints(0n, 0n)).toEqual([]);
    const degenerate = curvePoints(1n, 1n); // only x = 1 survives: one vertical line, nothing to draw
    expect(degenerate.length).toBeGreaterThan(0);
    expect(new Set(degenerate.map((p) => p.x)).size).toBe(1);
    const tiny = curvePoints(3n, 5n);
    expect(tiny.length).toBeGreaterThan(0);
    expect(tiny.length).toBeLessThan(60); // the samples that rounded to x = 0 are gone
    for (const p of tiny) {
      expect(p.x).toBeGreaterThan(0n);
      expect(p.y).toBeGreaterThan(0n);
    }
    for (let i = 1; i < tiny.length; i++) {
      expect(tiny[i].x).toBeGreaterThanOrEqual(tiny[i - 1].x);
      expect(tiny[i].y).toBeLessThanOrEqual(tiny[i - 1].y);
    }
  });

  it("fixed() trims trailing zeros and never throws on NaN", () => {
    expect(fixed(2, 6)).toBe("2");
    expect(fixed(1.2345678, 4)).toBe("1.2346");
    expect(fixed(Number.NaN)).toBe("0");
  });

  it("14B-53: fixed() trims only the FRACTION — never the zeros of the integer part", () => {
    expect(fixed(1000, 0)).toBe("1000");
    expect(fixed(20, 0)).toBe("20");
    expect(fixed(100, 4)).toBe("100");
    expect(fixed(1.5, 4)).toBe("1.5");
    expect(fixed(0.000001, 6)).toBe("0.000001");
  });
});
