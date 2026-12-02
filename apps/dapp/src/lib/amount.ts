/** Decimal <-> integer base-unit conversion. Never uses floats or scientific notation. */

export function parseUnits(input: string, decimals: number): bigint {
  if (!/^\d+(\.\d+)?$/.test(input)) throw new RangeError(`invalid amount: ${JSON.stringify(input)}`);
  const [whole, frac = ""] = input.split(".");
  if (frac.length > decimals) throw new RangeError(`too many decimal places (max ${decimals})`);
  const padded = frac.padEnd(decimals, "0");
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(padded || "0");
}

export function formatUnits(value: bigint, decimals: number): string {
  const base = 10n ** BigInt(decimals);
  const whole = value / base;
  const frac = (value % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

export function minAmountOut(amountOut: bigint, slippageBps: number): bigint {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps > 10000) {
    throw new RangeError("slippageBps must be an integer in [0, 10000]");
  }
  return (amountOut * BigInt(10000 - slippageBps)) / 10000n;
}
