import { useMemo, useState } from "react";
import { formatUnits } from "../lib/amount.js";
import { changePct, depthLadder, type Depth, type PricePoint } from "../lib/depth.js";
import { fixed } from "../lib/poolMath.js";
import type { Pair } from "../market/pair.js";
import { fmtPrice, fmtReserve } from "../market/pair.js";
import { PoolCurve } from "../market/PoolCurve.js";
import { PairIcon, PanelTabs, Skeleton } from "../ui.js";

/** Human-unit reserves of the pair, or null while they are unknown. */
export function humanReserves(p: Pair): [number, number] | null {
  if (!p.r) return null;
  return [Number(formatUnits(p.r[0], p.a.decimals)), Number(formatUnits(p.r[1], p.b.decimals))];
}

const pct = (v: number | null) => (v === null ? "—" : `${v >= 0 ? "+" : ""}${v.toLocaleString("vi-VN", { maximumFractionDigits: 2 })}%`);
const qty = (v: number) => v.toLocaleString("vi-VN", { maximumFractionDigits: v >= 100 ? 0 : 2 });

/* ---------- pair bar ---------- */

/** The strip above the chart: the pair, its last price, and the facts a trader scans first. Change, high and
 *  low cover the event window the feed keeps (labelled as such), never an invented 24h. */
export function PairBar({ pair, history, swaps }: { pair: Pair; history: PricePoint[]; swaps: number | null }) {
  const { a, b, price, r } = pair;
  const ch = changePct(history);
  const priced = history.map((h) => h.price).filter((v) => v > 0);
  const hi = priced.length ? Math.max(...priced, price) : null;
  const lo = priced.length ? Math.min(...priced, price) : null;
  const tone = ch === null || ch === 0 ? "" : ch > 0 ? "up" : "down";
  const hr = humanReserves(pair);
  return (
    <div className="pairbar" data-testid="pairbar">
      <div className="pairbar-id">
        <PairIcon a={a.symbol} b={b.symbol} />
        <div>
          <b>{a.symbol}/{b.symbol}</b>
          <span className="muted small">Pool AMM, phí 0,30%</span>
        </div>
      </div>
      <div className="pairbar-price">
        <span className={`pairbar-last num ${tone}`} data-testid="trade-price">{price ? fmtPrice(price) : "…"}</span>
        <span className="muted small">{b.symbol} cho 1 {a.symbol}</span>
      </div>
      <dl className="pairbar-stats">
        <div><dt>Thay đổi</dt><dd className={`num ${tone}`} title="Từ sự kiện cũ nhất còn trong cửa sổ log">{pct(ch)}</dd></div>
        <div><dt>Cao nhất</dt><dd className="num">{hi ? fmtPrice(hi) : "—"}</dd></div>
        <div><dt>Thấp nhất</dt><dd className="num">{lo ? fmtPrice(lo) : "—"}</dd></div>
        <div><dt>Dự trữ {a.symbol}</dt><dd className="num" title={fmtReserve(r?.[0], a.decimals)}>{hr ? qty(hr[0]) : "…"}</dd></div>
        <div><dt>Dự trữ {b.symbol}</dt><dd className="num" title={fmtReserve(r?.[1], b.decimals)}>{hr ? qty(hr[1]) : "…"}</dd></div>
        <div><dt>Thanh khoản</dt><dd className="num">{hr ? `${qty(hr[1] * 2)} ${b.symbol}` : "…"}</dd></div>
        <div><dt>Số lệnh swap</dt><dd className="num">{swaps ?? "…"}</dd></div>
      </dl>
    </div>
  );
}

/* ---------- order book (depth ladder) ---------- */

const STEPS = [{ value: "0.1", label: "0,1%" }, { value: "0.25", label: "0,25%" }, { value: "1", label: "1%" }] as const;
type Step = (typeof STEPS)[number]["value"];

/** The curve read as a book: asks above the spot price (the pool sells base as the price rises), bids below.
 *  Bars show the running total, like an exchange depth ladder. */
export function OrderBook({ pair }: { pair: Pair }) {
  const [step, setStep] = useState<Step>("0.25");
  const hr = humanReserves(pair);
  const depth = hr ? depthLadder(hr[0], hr[1], 7, Number(step)) : null;
  const max = depth ? Math.max(depth.asks[depth.asks.length - 1]?.total ?? 0, depth.bids[depth.bids.length - 1]?.total ?? 0) : 0;
  const row = (l: Depth["asks"][number], side: "ask" | "bid") => (
    <div key={`${side}${l.price}`} className={`ob-row ${side}`} style={{ ["--fill" as string]: `${max ? (l.total / max) * 100 : 0}%` }}>
      <span className={`num ${side === "ask" ? "down" : "up"}`}>{fixed(l.price, 4)}</span>
      <span className="num">{qty(l.size)}</span>
      <span className="num">{qty(l.total)}</span>
    </div>
  );
  return (
    <section className="tpanel ob" aria-label="order-book">
      <header className="tpanel-head">
        <h2>Sổ độ sâu</h2>
        <PanelTabs label="bước giá" value={step} onChange={setStep} options={STEPS.map((s) => ({ value: s.value, label: s.label }))} />
      </header>
      <div className="ob-head"><span>Giá {pair.b.symbol}</span><span>Lượng {pair.a.symbol}</span><span>Tổng</span></div>
      {!depth ? <div className="tpanel-body"><Skeleton h={300} /></div> : (
        <div className="ob-body" data-testid="order-book">
          <div className="ob-side">{[...depth.asks].reverse().map((l) => row(l, "ask"))}</div>
          <div className="ob-mid">
            <span className="num">{fmtPrice(depth.mid)}</span>
            <span className="muted small">giá hiện tại</span>
          </div>
          <div className="ob-side">{depth.bids.map((l) => row(l, "bid"))}</div>
        </div>
      )}
      <p className="tpanel-foot muted small">Tính từ x·y=k trên dự trữ hiện tại, chưa gồm phí. Pool không có lệnh chờ.</p>
    </section>
  );
}

/* ---------- charts ---------- */

const W = 720, H = 340, PAD = { l: 8, r: 64, t: 16, b: 26 };

function yScale(min: number, max: number) {
  const span = max - min || Math.abs(max) * 0.02 || 1;
  const lo = min - span * 0.15, hi = max + span * 0.15;
  return { lo, hi, y: (v: number) => PAD.t + (1 - (v - lo) / (hi - lo)) * (H - PAD.t - PAD.b) };
}

const hhmm = (t: number | null) => (t ? new Date(t * 1000).toISOString().slice(11, 16) : "");

/** Price after every pool event in the window, as a step line (an AMM price only moves on a trade), extended
 *  to now at the current price. */
export function PriceChart({ history, price, base, quote }: { history: PricePoint[]; price: number; base: string; quote: string }) {
  const pts = useMemo(() => [...history.filter((h) => h.price > 0).map((h) => h.price), ...(price ? [price] : [])], [history, price]);
  if (pts.length === 0) return <div className="chart-empty muted">Chưa có giao dịch để vẽ giá.</div>;
  const { y, lo, hi } = yScale(Math.min(...pts), Math.max(...pts));
  const n = Math.max(pts.length - 1, 1);
  const x = (i: number) => PAD.l + (i / n) * (W - PAD.l - PAD.r);
  let d = `M${x(0).toFixed(1)},${y(pts[0]).toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) d += ` H${x(i).toFixed(1)} V${y(pts[i]).toFixed(1)}`;
  if (pts.length === 1) d += ` H${x(1).toFixed(1)}`;
  const last = pts[pts.length - 1];
  const up = last >= pts[0];
  const grid = [0, 1, 2, 3, 4].map((i) => lo + ((hi - lo) * i) / 4);
  return (
    <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Giá ${base}/${quote} sau mỗi sự kiện pool`} data-testid="price-chart">
      <defs>
        <linearGradient id="priceFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={up ? "var(--up)" : "var(--down)"} stopOpacity=".22" />
          <stop offset="100%" stopColor={up ? "var(--up)" : "var(--down)"} stopOpacity="0" />
        </linearGradient>
      </defs>
      {grid.map((g) => (
        <g key={g}>
          <line x1={PAD.l} x2={W - PAD.r} y1={y(g)} y2={y(g)} stroke="var(--line-2)" />
          <text x={W - PAD.r + 6} y={y(g) + 4} className="axis">{fixed(g, 4)}</text>
        </g>
      ))}
      <path d={`${d} V${H - PAD.b} H${x(0).toFixed(1)} Z`} fill="url(#priceFill)" />
      <path d={d} fill="none" stroke={up ? "var(--up)" : "var(--down)"} strokeWidth={1.8} />
      <line x1={PAD.l} x2={W - PAD.r} y1={y(last)} y2={y(last)} stroke={up ? "var(--up)" : "var(--down)"} strokeDasharray="2 3" />
      <rect x={W - PAD.r + 2} y={y(last) - 9} width={PAD.r - 4} height={18} rx={3} fill={up ? "var(--up)" : "var(--down)"} />
      <text x={W - PAD.r + 6} y={y(last) + 4} className="axis tag">{fixed(last, 4)}</text>
      <text x={PAD.l} y={H - 8} className="axis">{hhmm(history[0]?.time ?? null)}</text>
      <text x={W - PAD.r} y={H - 8} className="axis" textAnchor="end">bây giờ</text>
    </svg>
  );
}

/** Cumulative depth on both sides of the spot price, from the same ladder the book shows (finer steps). */
export function DepthChart({ pair }: { pair: Pair }) {
  const hr = humanReserves(pair);
  const depth = hr ? depthLadder(hr[0], hr[1], 40, 0.25) : null;
  if (!depth) return <div className="chart-empty muted">Pool chưa có thanh khoản.</div>;
  const bids = [...depth.bids].reverse();
  const minP = bids[0]?.price ?? depth.mid, maxP = depth.asks[depth.asks.length - 1].price;
  const maxT = Math.max(depth.asks[depth.asks.length - 1].total, bids[0]?.total ?? 0);
  const x = (p: number) => PAD.l + ((p - minP) / (maxP - minP)) * (W - PAD.l - PAD.r);
  const y = (t: number) => H - PAD.b - (t / maxT) * (H - PAD.t - PAD.b);
  const bidPath = `M${x(minP)},${H - PAD.b} ${bids.map((l) => `L${x(l.price).toFixed(1)},${y(l.total).toFixed(1)}`).join(" ")} L${x(depth.mid)},${y(0)} Z`;
  const askPath = `M${x(depth.mid)},${y(0)} ${depth.asks.map((l) => `L${x(l.price).toFixed(1)},${y(l.total).toFixed(1)}`).join(" ")} L${x(maxP)},${H - PAD.b} Z`;
  return (
    <svg className="chart-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Độ sâu ${pair.a.symbol}/${pair.b.symbol} quanh giá hiện tại`} data-testid="depth-chart">
      {[0.25, 0.5, 0.75, 1].map((f) => (
        <g key={f}>
          <line x1={PAD.l} x2={W - PAD.r} y1={y(maxT * f)} y2={y(maxT * f)} stroke="var(--line-2)" />
          <text x={W - PAD.r + 6} y={y(maxT * f) + 4} className="axis">{qty(maxT * f)}</text>
        </g>
      ))}
      <path d={bidPath} fill="var(--up)" fillOpacity=".16" stroke="var(--up)" strokeWidth={1.6} />
      <path d={askPath} fill="var(--down)" fillOpacity=".16" stroke="var(--down)" strokeWidth={1.6} />
      <line x1={x(depth.mid)} x2={x(depth.mid)} y1={PAD.t} y2={H - PAD.b} stroke="var(--muted)" strokeDasharray="3 3" />
      <text x={PAD.l} y={H - 8} className="axis">{fixed(minP, 4)}</text>
      <text x={x(depth.mid)} y={H - 8} className="axis" textAnchor="middle">{fixed(depth.mid, 4)}</text>
      <text x={W - PAD.r} y={H - 8} className="axis" textAnchor="end">{fixed(maxP, 4)}</text>
    </svg>
  );
}

type ChartTab = "price" | "depth" | "curve";

/** The centre panel: price line, depth, or the x·y=k curve itself. */
export function ChartPanel({ pair, history }: { pair: Pair; history: PricePoint[] }) {
  const [tab, setTab] = useState<ChartTab>("price");
  return (
    <section className="tpanel chart-panel" aria-label="chart">
      <header className="tpanel-head">
        <PanelTabs label="loại biểu đồ" value={tab} onChange={setTab}
                   options={[{ value: "price", label: "Giá" }, { value: "depth", label: "Độ sâu" }, { value: "curve", label: "Đường cong" }]} />
        <span className="muted small">Cập nhật mỗi 4 giây</span>
      </header>
      <div className="tpanel-body chart-body">
        {tab === "price" && <PriceChart history={history} price={pair.price} base={pair.a.symbol} quote={pair.b.symbol} />}
        {tab === "depth" && <DepthChart pair={pair} />}
        {tab === "curve" && (pair.r
          ? <PoolCurve r0={pair.r[0]} r1={pair.r[1]} symbol0={pair.a.symbol} symbol1={pair.b.symbol} priceLabel={fixed(pair.price, 6)} />
          : <Skeleton h={300} />)}
      </div>
    </section>
  );
}
