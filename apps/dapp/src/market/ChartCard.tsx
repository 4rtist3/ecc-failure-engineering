import { formatUnits } from "../lib/amount.js";
import type { AppConfig } from "../lib/config.js";
import { fixed } from "../lib/poolMath.js";
import { Card, Dot, Skeleton } from "../ui.js";
import { fmtPrice, fmtReserve, usePair } from "./pair.js";
import { PoolCurve } from "./PoolCurve.js";

/** Centre of the trade page: the pair, its live spot price from the reserves, and the pool curve. */
export function ChartCard({ config }: { config: AppConfig }) {
  const p = usePair(config);
  const { a, b, r, price } = p;
  return (
    <Card className="chart-card" label="chart"
          title={<span className="chart-title"><b className="mono">{a.symbol}/{b.symbol}</b><span className="muted small">Pool · constant-product</span></span>}
          actions={<span className="pill"><Dot tone={r ? "ok" : "pending"} /> anvil · cập nhật 4 s</span>}>
      <div className="px-row">
        <span className="px-big mono" data-testid="trade-price">{price ? fmtPrice(price) : "…"}</span>
        <span className="px-unit">{b.symbol}</span>
        <span className="muted small">≈ 1 {a.symbol}</span>
      </div>
      <div className="px-mini">
        <span>Reserve <b className="mono">{fmtReserve(r?.[0], a.decimals)}</b> {a.symbol}</span>
        <span>Reserve <b className="mono">{fmtReserve(r?.[1], b.decimals)}</b> {b.symbol}</span>
        <span>LP <b className="mono">{p.total === null ? "…" : formatUnits(p.total, 18)}</b></span>
        <span>Phí <b className="mono">0.30%</b></span>
      </div>
      {r ? <PoolCurve r0={r[0]} r1={r[1]} symbol0={a.symbol} symbol1={b.symbol} priceLabel={fixed(price, 6)} /> : <Skeleton h={260} />}
    </Card>
  );
}
