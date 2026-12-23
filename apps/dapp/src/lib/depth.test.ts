import { describe, expect, it } from "vitest";
import { changePct, depthLadder, priceHistory } from "./depth.js";
import type { PoolEvent } from "./poolEvents.js";

const T0 = "0x1111111111111111111111111111111111111111";
const T1 = "0x2222222222222222222222222222222222222222";
const ev = (p: Partial<PoolEvent> & Pick<PoolEvent, "kind">, block: bigint): PoolEvent => ({
  id: `${block}`, blockNumber: block, time: Number(block), txHash: "0x", logIndex: 0, recipient: "", ...p,
});

describe("depthLadder — the curve read as a book", () => {
  it("prices levels around the spot price and keeps x·y = k at each level", () => {
    const d = depthLadder(100_000, 200_000, 4, 1)!;
    expect(d.mid).toBe(2);
    expect(d.asks.map((l) => l.price)).toEqual([2.02, 2.04, 2.06, 2.08]);
    expect(d.bids.map((l) => +l.price.toFixed(6))).toEqual([1.98, 1.96, 1.94, 1.92]);
    for (const l of d.asks) {
      const x = 100_000 - l.total; // token0 left in the pool at that price
      expect(x * (x * l.price)).toBeCloseTo(100_000 * 200_000, 0);
    }
  });

  it("sizes are the steps between levels and add up to the running total", () => {
    const d = depthLadder(100_000, 200_000, 5, 0.5)!;
    for (const side of [d.asks, d.bids]) {
      let sum = 0;
      for (const l of side) { expect(l.size).toBeGreaterThan(0); sum += l.size; expect(l.total).toBeCloseTo(sum, 6); }
    }
  });

  it("refuses an empty pool instead of drawing a fake book", () => {
    expect(depthLadder(0, 200)).toBeNull();
    expect(depthLadder(100, 0)).toBeNull();
  });
});

describe("priceHistory — replayed backwards from the current reserves", () => {
  it("undoes swaps, mints and burns newest first and returns oldest first", () => {
    // oldest → newest: mint 100/200, swap 10 token0 in for 19 token1 out, burn 5/9
    const events = [
      ev({ kind: "remove", amount0: 5n, amount1: 9n }, 3n),
      ev({ kind: "swap", tokenIn: T0 as `0x${string}`, amountIn: 10n, amountOut: 19n }, 2n),
      ev({ kind: "add", amount0: 100n, amount1: 200n }, 1n),
    ];
    // current reserves after all three: (100+10-5, 200-19-9) = (105, 172)
    const h = priceHistory(events, 105n, 172n, T0, 0, 0);
    expect(h.map((p) => p.kind)).toEqual(["add", "swap", "remove"]);
    expect(h[0].price).toBeCloseTo(2, 9);          // after the mint: 200/100
    expect(h[1].price).toBeCloseTo(181 / 110, 9);  // after the swap
    expect(h[2].price).toBeCloseTo(172 / 105, 9);  // now
    expect(changePct(h)).toBeCloseTo(((172 / 105) - 2) / 2 * 100, 9);
  });

  it("a swap of token1 moves the other way", () => {
    const h = priceHistory([ev({ kind: "swap", tokenIn: T1 as `0x${string}`, amountIn: 20n, amountOut: 9n }, 1n)], 91n, 220n, T0, 0, 0);
    expect(h).toHaveLength(1);
    expect(h[0].price).toBeCloseTo(220 / 91, 9);
  });

  it("scales by the token decimals and needs two points for a change", () => {
    const h = priceHistory([ev({ kind: "add", amount0: 10n ** 18n, amount1: 2n * 10n ** 6n }, 1n)], 10n ** 18n, 2n * 10n ** 6n, T0, 18, 6);
    expect(h[0].price).toBeCloseTo(2, 9);
    expect(changePct(h)).toBeNull();
  });
});
