import { useReadContract } from "wagmi";
import type { Hex } from "viem";
import { poolAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { poolOrder } from "../lib/liquidity.js";
import { fixed, spotPrice } from "../lib/poolMath.js";
import { POLL } from "../lib/wagmiQuery.js";

export interface Pair {
  a: TokenInfo; // token0
  b: TokenInfo; // token1
  r?: [bigint, bigint];
  total: bigint | null;
  /** 1 a in b (human units); 0 while reserves are unknown. */
  price: number;
  inverse: number;
}

/** The one listed pair, read from the pool contract: token order, reserves, LP supply, spot price. */
export function usePair(config: AppConfig): Pair {
  const { pool, tokenA, tokenB } = config;
  const token0 = useReadContract({ address: pool, abi: poolAbi, functionName: "token0" });
  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves", query: POLL });
  const supply = useReadContract({ address: pool, abi: poolAbi, functionName: "totalSupply", query: POLL });
  const [a, b] = poolOrder(typeof token0.data === "string" ? token0.data : undefined, [tokenA, tokenB] as [TokenInfo, TokenInfo]);
  const r = reserves.data as [bigint, bigint] | undefined;
  return {
    a, b, r,
    total: typeof supply.data === "bigint" ? supply.data : null,
    price: r ? spotPrice(r[0], r[1], a.decimals, b.decimals) : 0,
    inverse: r ? spotPrice(r[1], r[0], b.decimals, a.decimals) : 0,
  };
}

export const fmtPrice = (v: number) => (v ? v.toLocaleString("vi-VN", { maximumFractionDigits: 6 }) : "…");
export const fmtReserve = (v: bigint | undefined, d: number) => (v === undefined ? "…" : formatUnits(v, d));
export { fixed, poolAbi };
export type { Hex };
