import { useReadContract } from "wagmi";
import type { Hex } from "viem";
import { erc20Abi, poolAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { poolOrderStrict, sharePercent } from "../lib/liquidity.js";
import { POLL } from "../lib/wagmiQuery.js";
import { Badge, Card, Dot, Stat } from "../ui.js";
import { LiquidityFlow } from "./LiquidityFlow.js";

export interface LiquidityPageProps { owner: Hex; config: AppConfig }

/** "Thanh khoản": your LP position (share, underlying tokens) on top of the real add/remove flow. */
export function LiquidityPage({ owner, config }: LiquidityPageProps) {
  const { pool, tokenA, tokenB } = config;
  const tokens: [TokenInfo, TokenInfo] = [tokenA, tokenB];
  const token0 = useReadContract({ address: pool, abi: poolAbi, functionName: "token0" });
  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves", query: POLL });
  const supply = useReadContract({ address: pool, abi: poolAbi, functionName: "totalSupply", query: POLL });
  const lp = useReadContract({ address: pool, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  // 14B-54: reserves and the underlying tokens are in POOL order; until token0 has been read the symbols would be
  // a guess, so the numbers stay hidden instead of being shown under the wrong token.
  const pair = poolOrderStrict(typeof token0.data === "string" ? token0.data : undefined, tokens);
  const [a, b] = pair ?? tokens; // labels only
  const r = reserves.data as [bigint, bigint] | undefined;
  const total = typeof supply.data === "bigint" ? supply.data : 0n;
  const mine = typeof lp.data === "bigint" ? lp.data : undefined;
  const share = mine === undefined || !pair ? null : sharePercent(mine, total);
  const under = mine === undefined || !r || !pair ? null : [total ? (mine * r[0]) / total : 0n, total ? (mine * r[1]) / total : 0n];
  return (
    <section className="stack" aria-label="liquidity-view">
      <Card
        title="Vị thế LP của bạn"
        description="LP token chính là contract pool. Rút được lượng token tỉ lệ với phần sở hữu của bạn trong tổng supply."
        actions={mine === undefined ? <Dot tone="pending" /> : mine > 0n ? <Dot tone="ok" /> : <BadgeNone />}
      >
        <div className="stats">
          <Stat label={`LP ${a.symbol}/${b.symbol}`} value={mine === undefined ? "…" : formatUnits(mine, 18)} testid="my-lp" />
          <Stat label="Phần pool" value={share === null ? "…" : `${share}%`} testid="my-share" />
          <Stat label={`${a.symbol} rút được`} value={under ? formatUnits(under[0], a.decimals) : "…"} testid="my-under-0" />
          <Stat label={`${b.symbol} rút được`} value={under ? formatUnits(under[1], b.decimals) : "…"} testid="my-under-1" />
        </div>
        <p className="muted small">Tổng supply {formatUnits(total, 18)} LP · reserve {r && pair ? `${formatUnits(r[0], a.decimals)} ${a.symbol} / ${formatUnits(r[1], b.decimals)} ${b.symbol}` : "…"}. Phí 3/1000 của mỗi swap đi vào pool, chia cho LP theo phần sở hữu. Rủi ro: mất giá tạm thời khi tỷ giá đổi so với giữ token.</p>
      </Card>
      <LiquidityFlow owner={owner} config={config} />
    </section>
  );
}

function BadgeNone() {
  return <Badge tone="neutral">chưa có LP</Badge>;
}
