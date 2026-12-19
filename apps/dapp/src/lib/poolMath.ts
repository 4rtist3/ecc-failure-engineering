/** Constant-product pool maths, mirroring `contracts/src/libraries/PoolMath.sol` (3/1000 fee, rounded down).
 *  Used only for DISPLAY (the curve chart, price, a position's share). Real quotes always come from the
 *  contract (`quoteExactInput`) or the backend — never from this file. */

export interface XY { x: bigint; y: bigint }

export const FEE_NUM = 3n;
export const FEE_DEN = 1000n;

/** Same integer arithmetic as PoolMath.getAmountOut; null where the contract would revert. */
export function amountOut(amountIn: bigint, reserveIn: bigint, reserveOut: bigint): bigint | null {
  if (amountIn <= 0n || reserveIn <= 0n || reserveOut <= 0n) return null;
  const withFee = amountIn * (FEE_DEN - FEE_NUM);
  const out = (withFee * reserveOut) / (reserveIn * FEE_DEN + withFee);
  return out === 0n ? null : out;
}

/** Mid price move of an exact-input swap into `reserveIn`, in percent: Δ/(R+Δ). */
export function priceImpactPct(amountIn: bigint, reserveIn: bigint): number {
  if (amountIn <= 0n || reserveIn <= 0n) return 0;
  const denom = reserveIn + amountIn;
  return Number((amountIn * 1_000_000n) / denom) / 10_000;
}

/** Units of `out` per 1 unit of `in`, in human decimals (0 when a reserve is empty):
 *  (rOut / 10^decOut) / (rIn / 10^decIn) = rOut/rIn × 10^(decIn − decOut). */
export function spotPrice(reserveIn: bigint, reserveOut: bigint, decIn: number, decOut: number): number {
  if (reserveIn <= 0n || reserveOut <= 0n) return 0;
  const scaled = (reserveOut * 10n ** 36n) / reserveIn; // rOut/rIn × 1e36, exact to 36 digits
  return Number(scaled) / 1e36 * 10 ** (decIn - decOut);
}

/** Points of x·y = k around the current reserves: x from 0.2·r0 to 5·r0, y = k/x. For the chart only.
 *  A reserve of a few base units rounds the first samples to x = 0 (k/x would throw) and can round y to 0,
 *  so only strictly positive samples are returned; the chart must cope with fewer (or no) points. */
export function curvePoints(r0: bigint, r1: bigint, n = 60): XY[] {
  if (r0 <= 0n || r1 <= 0n || n < 2) return [];
  const k = r0 * r1;
  const pts: XY[] = [];
  for (let i = 0; i < n; i++) {
    const x = (r0 * (20n + (480n * BigInt(i)) / BigInt(n - 1))) / 100n;
    if (x <= 0n) continue;
    const y = k / x;
    if (y <= 0n) continue;
    pts.push({ x, y });
  }
  return pts;
}

/** "1.234567" — at most `digits` decimals, "." as the separator (for the chart, which is not locale-formatted). */
export function fixed(v: number, digits = 4): string {
  return Number.isFinite(v) ? v.toFixed(Math.min(digits, 8)).replace(/\.?0+$/, "") : "0";
}
