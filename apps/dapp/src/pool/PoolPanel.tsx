import { useReadContract } from "wagmi";
import { POLL } from "../lib/wagmiQuery.js";
import type { Hex } from "viem";
import { poolAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import { isFaultProfile, type Profile, type TokenInfo } from "../lib/config.js";
import { poolOrder } from "../lib/liquidity.js";
import { Badge, Card, Dot, Stat } from "../ui.js";

export interface PoolPanelProps { pool: Hex; tokens: [TokenInfo, TokenInfo]; chainId: number; profile: Profile }

export const PROFILE_LABEL: Record<Profile, string> = {
  standard: "standard — bản chuẩn",
  D_missing_validation: "D_missing_validation — tắt SEC-C01 (point validation)",
  E_nonce_bias: "E_nonce_bias — tắt SEC-N01 (nonce signer)",
  F_vulnerable_build: "F_vulnerable_build — tắt SEC-F01 (constant-time)",
  G_weak_policy: "G_weak_policy — tắt SEC-V01 (verifier policy)",
  fixed: "fixed — đã vá",
};

const PROFILE_HINT: Record<Profile, string> = {
  standard: "không bật lỗi nào",
  D_missing_validation: "một lỗi lab đang bật — chỉ để tấn công trong lab",
  E_nonce_bias: "một lỗi lab đang bật — chỉ để tấn công trong lab",
  F_vulnerable_build: "một lỗi lab đang bật — chỉ để tấn công trong lab",
  G_weak_policy: "một lỗi lab đang bật — chỉ để tấn công trong lab",
  fixed: "đã vá",
};

/** UI12: reserves, LP supply, chainId and the operator-chosen profile (read-only; no toggle). */
export function PoolPanel({ pool, tokens, chainId, profile }: PoolPanelProps) {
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
      description="Constant-product, phí 3/1000. LP token chính là contract pool."
      actions={<><Dot tone={reserves.data ? "ok" : "pending"} /><Badge tone={isFaultProfile(profile) ? "bad" : profile === "fixed" ? "ok" : "neutral"}>profile {profile}</Badge></>}
    >
      <div className="stats">
        <Stat label={`Reserve ${a.symbol}`} value={r ? formatUnits(r[0], a.decimals) : "…"} testid="reserve-0" />
        <Stat label={`Reserve ${b.symbol}`} value={r ? formatUnits(r[1], b.decimals) : "…"} testid="reserve-1" />
        <Stat label="LP supply" value={total === null ? "…" : formatUnits(total, 18)} testid="lp-supply" />
        <Stat label="Chain ID" value={chainId} testid="chain-id" />
      </div>
      <p className="muted" data-testid="profile">
        Profile: <strong className={`profile-${profile}`}>{PROFILE_LABEL[profile]}</strong> ({PROFILE_HINT[profile]}).
        Profile do operator cấu hình khi dựng môi trường; người dùng không có nút đổi sang bản lỗi.
      </p>
    </Card>
  );
}
