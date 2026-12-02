/** Constant-product liquidity quotes, mirroring ConstantProductPool (ADR 0005). Integer math. */

export function addQuote(amountA: bigint, reserveA: bigint, reserveB: bigint): bigint {
  return (amountA * reserveB) / reserveA;
}

export function lpMinted(amountA: bigint, amountB: bigint, reserveA: bigint, reserveB: bigint, totalLp: bigint): bigint {
  const fromA = (amountA * totalLp) / reserveA;
  const fromB = (amountB * totalLp) / reserveB;
  return fromA < fromB ? fromA : fromB;
}

export function removeQuote(lp: bigint, totalLp: bigint, reserveA: bigint, reserveB: bigint): { amountA: bigint; amountB: bigint } {
  return { amountA: (lp * reserveA) / totalLp, amountB: (lp * reserveB) / totalLp };
}
