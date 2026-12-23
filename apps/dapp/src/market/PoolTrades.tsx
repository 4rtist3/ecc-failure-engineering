import type { Hex } from "viem";
import { formatUnits } from "../lib/amount.js";
import type { AppConfig } from "../lib/config.js";
import { tokenInOf } from "../lib/poolEvents.js";
import { fixed } from "../lib/poolMath.js";
import { Card, Skeleton } from "../ui.js";
import { usePoolFeed, type FeedState } from "./usePoolFeed.js";

export interface PoolTradesProps {
  config: AppConfig; /** test seam */ loadFeed?: (pool: Hex, fromBlock: bigint) => Promise<import("../lib/poolEvents.js").PoolEvent[]>; limit?: number;
  /** The feed a parent already polls (the trade terminal); without it this panel polls its own. */
  feed?: FeedState;
}

const hhmmss = (t: number) => new Date(t * 1000).toISOString().slice(11, 19);

/** "Giao dịch gần nhất" — the pool's Swap logs, newest first, in the 3-column shape exchanges use
 *  (price · amount · time). Only swaps are listed; Mint/Burn are in the full pool activity table. */
export function PoolTrades({ config, loadFeed, limit = 30, feed: shared }: PoolTradesProps) {
  const own = usePoolFeed(shared ? null : config.pool, loadFeed);
  const feed = shared ?? own;
  const tokens: [AppConfig["tokenA"], AppConfig["tokenB"]] = [config.tokenA, config.tokenB];
  const swaps = feed.kind === "ready" ? feed.events.filter((e) => e.kind === "swap").slice(0, limit) : [];
  return (
    <Card className="trades-card" label="pool-trades" title="Giao dịch thị trường">
      <div className="trades-head"><span>Giá</span><span>Số lượng</span><span>Thời gian</span></div>
      {feed.kind === "loading" && <Skeleton h={180} />}
      {feed.kind === "error" && <p className="alert" role="alert">Không đọc được log pool: {feed.message}</p>}
      {feed.kind === "ready" && swaps.length === 0 && <p className="muted small" data-testid="trades-empty">Chưa có swap nào trên pool.</p>}
      {feed.kind === "ready" && swaps.length > 0 && (
        <div className="trades" data-testid="pool-trades">
          {swaps.map((e) => {
            const inn = tokenInOf(e, tokens);
            const isSellA = !!inn && inn.address.toLowerCase() === config.tokenA.address.toLowerCase();
            const outTok = isSellA ? config.tokenB : config.tokenA;
            const price = e.amountIn && e.amountOut ? Number(formatUnits(e.amountOut, outTok.decimals)) / Number(formatUnits(e.amountIn, inn?.decimals ?? 18)) : 0;
            return (
              <div key={e.id} className="trade-row" data-testid="trade-row" data-side={isSellA ? "sell" : "buy"}>
                <span className={`mono ${isSellA ? "down" : "up"}`}>{fixed(price, 6)}</span>
                <span className="mono">{formatUnits(e.amountIn ?? 0n, inn?.decimals ?? 18)} {inn?.symbol ?? "?"}</span>
                <span className="mono muted" title="UTC">{e.time ? hhmmss(e.time) : "—"}</span>
              </div>
            );
          })}
        </div>
      )}
      <p className="muted small trades-foot">Đỏ là bán {config.tokenA.symbol}, xanh là mua. Giờ UTC.</p>
    </Card>
  );
}
