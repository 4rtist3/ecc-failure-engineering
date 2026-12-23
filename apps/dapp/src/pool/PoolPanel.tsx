import { useReadContract } from "wagmi";
import { POLL } from "../lib/wagmiQuery.js";
import type { Hex } from "viem";
import { poolAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import type { Profile, TokenInfo } from "../lib/config.js";
import { poolOrder } from "../lib/liquidity.js";
import { Card, Dot, Stat } from "../ui.js";

export interface PoolPanelProps { pool: Hex; tokens: [TokenInfo, TokenInfo]; chainId: number; profile: Profile }

export const PROFILE_LABEL: Record<Profile, string> = {
  standard: "standard — bản chuẩn",
  D_missing_validation: "D_missing_validation — tắt SEC-C01 (point validation)",
  E_nonce_bias: "E_nonce_bias — tắt SEC-N01 (nonce signer)",
  F_vulnerable_build: "F_vulnerable_build — tắt SEC-F01 (constant-time)",
  G_weak_policy: "G_weak_policy — tắt SEC-V01 (verifier policy)",
  fixed: "fixed — đã vá",
};

/** UI12: reserves, LP supply and chainId. The fault profile is an operator concern and lives in the console;
 *  `profile` stays in the props so the console can reuse this panel, but the exchange never prints it. */
export function PoolPanel({ pool, tokens, chainId }: PoolPanelProps) {
  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves", query: POLL });
  const token0 = useReadContract({ address: pool, abi: poolAbi, functionName: "token0" });
  const supply = useReadContract({ address: pool, abi: poolAbi, functionName: "totalSupply", query: POLL });
  // 14B-54: the reserve labels follow token0/token1 — until token0 is read they would be a guess.
  const orderKnown = typeof token0.data === "string";
  const [a, b] = poolOrder(orderKnown ? (token0.data as string) : undefined, tokens);
  const r = orderKnown ? (reserves.data as [bigint, bigint] | undefined) : undefined;
  const total = typeof supply.data === "bigint" ? supply.data : null;
  return (
    <Card
      label="pool"
      title={<>Pool <span className="mono">{a.symbol}/{b.symbol}</span></>}
      description="Pool hằng số tích x·y=k, phí 0,30%. Token LP chính là hợp đồng pool."
      actions={<span className="pill"><Dot tone={reserves.data ? "ok" : "pending"} /> {reserves.data ? "Đang cập nhật" : "Đang đọc"}</span>}
    >
      <div className="stats">
        <Stat label={`Dự trữ ${a.symbol}`} value={r ? formatUnits(r[0], a.decimals) : "…"} testid="reserve-0" />
        <Stat label={`Dự trữ ${b.symbol}`} value={r ? formatUnits(r[1], b.decimals) : "…"} testid="reserve-1" />
        <Stat label="Tổng LP" value={total === null ? "…" : formatUnits(total, 18)} testid="lp-supply" />
        <Stat label="Mạng (chain ID)" value={chainId} testid="chain-id" />
      </div>
    </Card>
  );
}
