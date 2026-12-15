import { describe, expect, it } from "vitest";
import { amountOut, curvePoints, fixed, lpUnderlying, poolSharePct, priceImpactPct, spotPrice } from "./poolMath.js";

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

  it("LP share and underlying are pro-rata, integer", () => {
    expect(poolSharePct(25n, 100n)).toBeCloseTo(25, 4);
    expect(poolSharePct(0n, 100n)).toBe(0);
    expect(poolSharePct(5n, 0n)).toBe(0);
    const [u0, u1] = lpUnderlying(10n ** 18n, 10n ** 19n, 500n, 900n);
    expect([u0, u1]).toEqual([50n, 90n]);
    expect(lpUnderlying(0n, 10n, 1n, 1n)).toEqual([0n, 0n]);
  });

  it("fixed() trims trailing zeros and never throws on NaN", () => {
    expect(fixed(2, 6)).toBe("2");
    expect(fixed(1.2345678, 4)).toBe("1.2346");
    expect(fixed(Number.NaN)).toBe("0");
  });
});
