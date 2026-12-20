import { useReadContract } from "wagmi";
import { poolAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { poolOrder } from "../lib/liquidity.js";
import { spotPrice } from "../lib/poolMath.js";
import { POLL } from "../lib/wagmiQuery.js";

export interface Pair {
  a: TokenInfo; // token0
  b: TokenInfo; // token1
  /** Reserves in pool order; undefined while token0 is unknown (which reserve belongs to which token would be a guess). */
  r?: [bigint, bigint];
  total: bigint | null;
  /** 1 a in b (human units); 0 while reserves are unknown. */
  price: number;
  inverse: number;
  /** False while the pool's token0 has not been read. */
  orderKnown: boolean;
}

/** The one listed pair, read from the pool contract: token order, reserves, LP supply, spot price. */
export function usePair(config: AppConfig): Pair {
  const { pool, tokenA, tokenB } = config;
  const token0 = useReadContract({ address: pool, abi: poolAbi, functionName: "token0" });
  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves", query: POLL });
  const supply = useReadContract({ address: pool, abi: poolAbi, functionName: "totalSupply", query: POLL });
  // 14B-54: without token0 the pair order is a guess, so the reserves must not be labelled with a guessed symbol.
  const orderKnown = typeof token0.data === "string";
  const [a, b] = poolOrder(orderKnown ? (token0.data as string) : undefined, [tokenA, tokenB] as [TokenInfo, TokenInfo]);
  const r = orderKnown ? (reserves.data as [bigint, bigint] | undefined) : undefined;
  return {
    a, b, r, orderKnown,
    total: typeof supply.data === "bigint" ? supply.data : null,
    price: r ? spotPrice(r[0], r[1], a.decimals, b.decimals) : 0,
    inverse: r ? spotPrice(r[1], r[0], b.decimals, a.decimals) : 0,
  };
}

export const fmtPrice = (v: number) => (v ? v.toLocaleString("vi-VN", { maximumFractionDigits: 6 }) : "…");
export const fmtReserve = (v: bigint | undefined, d: number) => (v === undefined ? "…" : formatUnits(v, d));
