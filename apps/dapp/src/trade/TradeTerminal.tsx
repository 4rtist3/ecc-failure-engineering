import { useMemo, useState, type ReactNode } from "react";
import type { AppConfig } from "../lib/config.js";
import { priceHistory } from "../lib/depth.js";
import { usePair } from "../market/pair.js";
import { PoolTrades } from "../market/PoolTrades.js";
import { usePoolFeed } from "../market/usePoolFeed.js";
import { Icon, PanelTabs } from "../ui.js";
import { ChartPanel, OrderBook, PairBar } from "./terminalParts.js";

export interface TradeTerminalProps {
  config: AppConfig;
  /** True once a wallet on the right chain can trade; the terminal is the "product flow" only then. */
  ready: boolean;
  /** Right column: the order form (or what stands in for it before a wallet is connected), then assets. */
  order: ReactNode;
  /** Bottom tabs: the wallet's orders and the pool facts. */
  orders: ReactNode;
  pool: ReactNode;
}

/** The trade page laid out like a spot exchange terminal: pair bar on top; chart, depth ladder and market
 *  trades in the middle; the order panel on the right; the wallet's orders underneath. Every number is read
 *  from the chain (reserves, logs) or computed from it; the pool feed is polled once here and shared. */
export function TradeTerminal({ config, ready, order, orders, pool }: TradeTerminalProps) {
  const pair = usePair(config);
  const feed = usePoolFeed(config.pool);
  const { r, a, b, orderKnown } = pair;
  const history = useMemo(
    () => (feed.kind === "ready" && r && orderKnown ? priceHistory(feed.events, r[0], r[1], a.address, a.decimals, b.decimals) : []),
    [feed, r, orderKnown, a.address, a.decimals, b.decimals],
  );
  const swaps = feed.kind === "ready" ? feed.events.filter((e) => e.kind === "swap").length : null;
  const [tab, setTab] = useState<"orders" | "pool">("orders");
  return (
    <div className="terminal" data-testid={ready ? "product-flow" : "trade-terminal"}>
      <div className="t-bar"><PairBar pair={pair} history={history} swaps={swaps} /></div>
      <div className="t-chart"><ChartPanel pair={pair} history={history} /></div>
      <div className="t-book"><OrderBook pair={pair} /></div>
      <div className="t-trades"><PoolTrades config={config} feed={feed} /></div>
      <div className="t-order">{order}</div>
      <section className="t-bottom tpanel" aria-label="bảng lệnh">
        <header className="tpanel-head">
          <PanelTabs label="bảng dưới" value={tab} onChange={setTab}
                     options={[{ value: "orders", label: <><Icon name="clock" size={14} /> Lệnh của tôi</> }, { value: "pool", label: <><Icon name="droplet" size={14} /> Thông tin pool</> }]} />
        </header>
        <div className="tpanel-body">{tab === "orders" ? orders : pool}</div>
      </section>
    </div>
  );
}
