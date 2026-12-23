/** Exchange-style views of a constant-product pool, derived only from data the chain gives us:
 *  - a depth ladder ("order book") computed from x·y = k: how much of token0 the pool hands out (asks) or
 *    absorbs (bids) before its price reaches each level. An AMM has no resting orders; this is the curve
 *    read as a book, before the 0.30% fee;
 *  - the price history, replayed backwards from the current reserves through the pool's own Swap/Mint/Burn logs.
 *  Display only: quotes and transfers never come from this file. */

import type { PoolEvent } from "./poolEvents.js";

export interface DepthLevel {
  /** Price of 1 token0 in token1 (human units) at this level. */
  price: number;
  /** token0 traded between the previous level and this one. */
  size: number;
  /** token0 traded from the spot price up to (asks) or down to (bids) this level. */
  total: number;
}

export interface Depth { mid: number; asks: DepthLevel[]; bids: DepthLevel[] }

/** x = reserve of token0, y = reserve of token1, both in human units. Price p = y/x, k = x·y, so at price p the
 *  pool holds x(p) = √(k/p) of token0. Asks: the pool sells token0 as the price rises; bids: it buys as it falls. */
export function depthLadder(x: number, y: number, levels = 10, stepPct = 0.25): Depth | null {
  if (!(x > 0) || !(y > 0) || !Number.isFinite(x * y) || levels < 1 || !(stepPct > 0)) return null;
  const k = x * y;
  const mid = y / x;
  const at = (p: number) => Math.sqrt(k / p);
  const asks: DepthLevel[] = [];
  const bids: DepthLevel[] = [];
  let prevAsk = x, prevBid = x;
  for (let i = 1; i <= levels; i++) {
    const up = mid * (1 + (stepPct * i) / 100);
    const down = mid * (1 - (stepPct * i) / 100);
    const xa = at(up);
    asks.push({ price: up, size: prevAsk - xa, total: x - xa });
    prevAsk = xa;
    if (down > 0) {
      const xb = at(down);
      bids.push({ price: down, size: xb - prevBid, total: xb - x });
      prevBid = xb;
    }
  }
  return { mid, asks, bids };
}

export interface PricePoint {
  /** Unix seconds of the block, or null when it could not be read. */
  time: number | null;
  block: bigint;
  /** Price of 1 token0 in token1 right after this event. */
  price: number;
  kind: PoolEvent["kind"];
}

/**
 * The pool's price after every logged event, oldest first. Starts from the current reserves (pool order,
 * base units) and undoes the events newest → oldest: a swap put `amountIn` of the sold token in and took
 * `amountOut` of the other out; a mint added (amount0, amount1); a burn removed them. Events must be the
 * newest-first window the feed keeps; anything older than the window is simply not shown.
 */
export function priceHistory(events: PoolEvent[], r0: bigint, r1: bigint, token0: string, dec0: number, dec1: number): PricePoint[] {
  const scale = 10 ** (dec0 - dec1);
  const price = (a: bigint, b: bigint) => (a > 0n && b > 0n ? (Number((b * 10n ** 18n) / a) / 1e18) * scale : 0);
  const out: PricePoint[] = [];
  let x = r0, y = r1;
  const t0 = token0.toLowerCase();
  for (const e of events) {
    out.push({ time: e.time, block: e.blockNumber, price: price(x, y), kind: e.kind });
    if (e.kind === "swap") {
      const in0 = (e.tokenIn ?? "").toLowerCase() === t0;
      const ain = e.amountIn ?? 0n, aout = e.amountOut ?? 0n;
      if (in0) { x -= ain; y += aout; } else { y -= ain; x += aout; }
    } else if (e.kind === "add") {
      x -= e.amount0 ?? 0n; y -= e.amount1 ?? 0n;
    } else {
      x += e.amount0 ?? 0n; y += e.amount1 ?? 0n;
    }
    if (x < 0n || y < 0n) break; // the window does not reach back to an event we could undo
  }
  return out.reverse();
}

/** Relative change in percent from the first to the last point; null with fewer than two priced points. */
export function changePct(points: PricePoint[]): number | null {
  const priced = points.filter((p) => p.price > 0);
  if (priced.length < 2) return null;
  const first = priced[0].price, last = priced[priced.length - 1].price;
  return ((last - first) / first) * 100;
}
