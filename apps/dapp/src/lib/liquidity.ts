/** Constant-product liquidity math, mirroring ConstantProductPool (ADR 0005). Integer math only. */
import { minAmountOut } from "./amount.js";
import type { Hex } from "viem";

export function addQuote(amountA: bigint, reserveA: bigint, reserveB: bigint): bigint {
  if (reserveA === 0n) throw new RangeError("pool has no liquidity: first deposit needs both amounts");
  return (amountA * reserveB) / reserveA;
}

export function lpMinted(amountA: bigint, amountB: bigint, reserveA: bigint, reserveB: bigint, totalLp: bigint): bigint {
  if (reserveA === 0n || reserveB === 0n || totalLp === 0n) return 0n;
  const fromA = (amountA * totalLp) / reserveA;
  const fromB = (amountB * totalLp) / reserveB;
  return fromA < fromB ? fromA : fromB;
}

export function removeQuote(lp: bigint, totalLp: bigint, reserveA: bigint, reserveB: bigint): { amountA: bigint; amountB: bigint } {
  if (totalLp === 0n) return { amountA: 0n, amountB: 0n };
  return { amountA: (lp * reserveA) / totalLp, amountB: (lp * reserveB) / totalLp };
}

export const LP_SLIPPAGE_BPS = 100; // 1%: pool ratio may move between the quote and inclusion

/** Order [tokenA, tokenB] the way the pool does (token0 first). Unknown token0 → keep A/B order. */
export function poolOrder<T extends { address: string }>(token0: string | undefined, tokens: [T, T]): [T, T] {
  if (!token0) return tokens;
  return token0.toLowerCase() === tokens[0].address.toLowerCase() ? tokens : [tokens[1], tokens[0]];
}

/**
 * Same order, but null while token0 has not been read. A caller that APPROVES, ADDS or REMOVES must not act on
 * the guessed A/B order: the amounts it would approve belong to the wrong token (14B-54). Display-only callers
 * keep using `poolOrder`.
 */
export function poolOrderStrict<T extends { address: string }>(token0: string | undefined, tokens: [T, T]): [T, T] | null {
  if (!token0) return null;
  return poolOrder(token0, tokens);
}

export function addArgs(amount0: bigint, amount1: bigint, to: Hex, deadline: bigint, slippageBps = LP_SLIPPAGE_BPS) {
  return [amount0, amount1, minAmountOut(amount0, slippageBps), minAmountOut(amount1, slippageBps), to, deadline] as const;
}

export function removeArgs(lp: bigint, reserve0: bigint, reserve1: bigint, totalLp: bigint, to: Hex, deadline: bigint, slippageBps = LP_SLIPPAGE_BPS) {
  const q = removeQuote(lp, totalLp, reserve0, reserve1);
  return [lp, minAmountOut(q.amountA, slippageBps), minAmountOut(q.amountB, slippageBps), to, deadline] as const;
}

export function lpShareBps(lpBalance: bigint, totalLp: bigint): number {
  if (totalLp === 0n) return 0;
  return Number((lpBalance * 10_000n) / totalLp);
}

/** Share of the pool in percent with 2 decimals. The bps integer must NOT be divided and printed as an integer:
 *  a 0.99 % position used to render as "0% pool" while my-lp was clearly non-zero (14B-56). */
export function sharePercent(lpBalance: bigint, totalLp: bigint): string {
  return (lpShareBps(lpBalance, totalLp) / 100).toLocaleString("vi-VN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}
