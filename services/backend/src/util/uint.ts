const DEC = /^(0|[1-9][0-9]{0,77})$/;
const MAX = (1n << 256n) - 1n;

/** Strict decimal uint256 parser; null for anything else (signs, decimals, exponents, > 2^256-1). */
export function parseUint256(v: unknown): bigint | null {
  if (typeof v !== "string" || !DEC.test(v)) return null;
  const n = BigInt(v);
  return n <= MAX ? n : null;
}

export const isAddress = (v: unknown): v is `0x${string}` => typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v);
export const isHash = (v: unknown): v is `0x${string}` => typeof v === "string" && /^0x[0-9a-fA-F]{64}$/.test(v);
