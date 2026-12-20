import { useReadContract } from "wagmi";
import type { Hex } from "viem";
import { BACKEND_URL } from "../chain.js";
import { poolAbi } from "../abis.js";
import { formatUnits, parseUnits } from "../lib/amount.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { POLL } from "../lib/wagmiQuery.js";
import { eventText, type PoolEvent } from "../lib/poolEvents.js";
import { fixed, priceImpactPct } from "../lib/poolMath.js";
import { Badge, Card, Dot, Empty, Icon, Skeleton, when } from "../ui.js";
import { PoolCurve } from "./PoolCurve.js";
import { usePoolFeed } from "./usePoolFeed.js";
import { usePair, fmtPrice, fmtReserve } from "./pair.js";

export interface MarketsProps { config: AppConfig; /** test seam: supply the feed instead of eth_getLogs */ loadFeed?: (pool: Hex, fromBlock: bigint) => Promise<PoolEvent[]>; onSwap?: () => void }

const KIND: Record<PoolEvent["kind"], { label: string; tone: "accent" | "ok" | "bad" }> = {
  swap: { label: "Swap", tone: "accent" },
  add: { label: "Thêm LP", tone: "ok" },
  remove: { label: "Rút LP", tone: "bad" },
};

/** "Thị trường": everything here is read from the chain — reserves, spot price, the constant-product curve,
 *  on-chain quotes, and the pool's own Swap/Mint/Burn history. There is no off-chain order book, so no
 *  candlestick chart and no 24h volume is invented. */
export function Markets({ config, loadFeed, onSwap }: MarketsProps) {
  const { pool } = config;
  const pair = usePair(config);
  const tokens: [TokenInfo, TokenInfo] = [config.tokenA, config.tokenB];
  const feed = usePoolFeed(pool, loadFeed);
  const { a, b, r, price, inverse } = pair;
  const s = feed.kind === "ready" ? feed.events.filter((e) => e.kind === "swap") : null;

  return (
    <section className="stack" aria-label="market">
      <div className="px-head" data-testid="market-ticker">
        <div className="px-main">
          <div className="px-pair"><b>{a.symbol}/{b.symbol}</b><Badge tone="accent">POOL</Badge><span className="muted small">Constant-product · phí 0.30%</span></div>
          <div className="px-price">
            <span className="px-big mono" data-testid="spot-price">{price ? fmtPrice(price) : "…"}</span>
            <span className="px-unit">{b.symbol}</span>
            <span className="muted small">≈ 1 {a.symbol}</span>
          </div>
        </div>
        <dl className="px-stats">
          <div><dt>Đảo chiều {b.symbol}/{a.symbol}</dt><dd className="mono">{inverse ? fmtPrice(inverse) : "…"}</dd></div>
          <div><dt>Reserve {a.symbol}</dt><dd className="mono">{fmtReserve(r?.[0], a.decimals)}</dd></div>
          <div><dt>Reserve {b.symbol}</dt><dd className="mono">{fmtReserve(r?.[1], b.decimals)}</dd></div>
          <div><dt>LP supply</dt><dd className="mono">{pair.total === null ? "…" : formatUnits(pair.total, 18)}</dd></div>
          <div><dt>Swap trên chain</dt><dd className="mono">{s ? s.length : "…"}</dd></div>
          <div><dt>Phí pool</dt><dd className="mono">0.30%</dd></div>
        </dl>
      </div>

      <Card className="pairs-card" title="Cặp giao dịch" description="Sàn chỉ có một pool; hai chiều của nó hiện như hai dòng. Không có cột %24h vì pool không có dữ liệu đó.">
        <table className="table cards" role="table">
          <caption className="visually-hidden">Hai chiều của pool: cặp, giá, khối lượng đọc từ log và thanh khoản.</caption>
          <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Cặp</th><th scope="col" role="columnheader" className="num">Giá</th><th scope="col" role="columnheader" className="num">Khối lượng (từ log)</th><th scope="col" role="columnheader" className="num">Thanh khoản</th><th scope="col" role="columnheader"><span className="visually-hidden">Thao tác</span></th></tr></thead>
          <tbody role="rowgroup">
            <PairRow base={b} quote={a} price={inverse} volume={s ? volumeOf(s, b) : null} r={r} a={a} b={b} onSwap={onSwap} />
            <PairRow base={a} quote={b} price={price} volume={s ? volumeOf(s, a) : null} r={r} a={a} b={b} onSwap={onSwap} />
          </tbody>
        </table>
      </Card>

      <div className="market-grid">
        <Card title={<><Icon name="layers" size={16} /> Đường cong pool</>} description={`x·y = k với k = reserve ${a.symbol} × reserve ${b.symbol}. Mỗi swap trượt dọc đường cong; điểm là vị trí hiện tại.`}>
          {r ? <PoolCurve r0={r[0]} r1={r[1]} symbol0={a.symbol} symbol1={b.symbol} priceLabel={fixed(price, 6)} /> : <Skeleton h={220} />}
        </Card>
        <Card title="Bảng quote on-chain" description={`Gọi thẳng pool.quoteExactInput — cùng công thức backend dùng cho /quote (${BACKEND_URL.replace(/^https?:\/\//, "")}).`}>
          <table className="table ladder cards" role="table">
            <caption className="visually-hidden">Quote on-chain cho các lượng bán tròn: lượng bán, lượng nhận, tỷ giá và tác động giá.</caption>
            <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Bán</th><th scope="col" role="columnheader" className="num">Nhận</th><th scope="col" role="columnheader" className="num">Tỷ giá</th><th scope="col" role="columnheader" className="num">Tác động giá</th></tr></thead>
            <tbody role="rowgroup">
              {["1", "10", "100", "1000"].map((amt) => (<QuoteRow key={`a${amt}`} pool={pool} tokenIn={a} tokenOut={b} amount={amt} reserveIn={r?.[0]} side="sell" />))}
              {["10", "100", "1000", "10000"].map((amt) => (<QuoteRow key={`b${amt}`} pool={pool} tokenIn={b} tokenOut={a} amount={amt} reserveIn={r?.[1]} side="buy" />))}
            </tbody>
          </table>
          <p className="muted small">Quote theo reserve hiện tại, chưa gồm trượt giá; một lệnh thật dùng minOut để rào. Đỏ: bán {a.symbol} · Xanh: bán {b.symbol}.</p>
        </Card>
      </div>

      <Card
        title="Hoạt động pool"
        description="Sự kiện Swap / Mint / Burn của contract pool, đọc bằng eth_getLogs. Toàn bộ người dùng, không chỉ ví của bạn."
        actions={feed.kind === "ready" && <><Dot tone="ok" /><FeedBadges events={feed.events} /></>}
      >
        {feed.kind === "loading" && <Skeleton h={48} />}
        {feed.kind === "error" && <p className="alert" role="alert" data-testid="feed-error">Không đọc được log pool: {feed.message}</p>}
        {feed.kind === "ready" && feed.events.length === 0 && (
          <div style={{ padding: ".5rem 0" }}><Empty icon="swap" title="Pool chưa có giao dịch nào">Gửi lệnh swap đầu tiên ở trang Giao dịch — nó sẽ hiện ở đây ngay khi có receipt.</Empty></div>
        )}
        {feed.kind === "ready" && feed.events.length > 0 && (
          <div className="table-wrap">
            <table className="table cards" role="table" data-testid="pool-feed">
              <caption className="visually-hidden">Sự kiện Swap, Mint và Burn của pool, mới nhất trước.</caption>
              <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Khối</th><th scope="col" role="columnheader">Loại</th><th scope="col" role="columnheader">Chi tiết</th><th scope="col" role="columnheader">Người nhận</th><th scope="col" role="columnheader">Tx</th><th scope="col" role="columnheader">Thời gian</th></tr></thead>
              <tbody role="rowgroup">
                {feed.events.slice(0, 30).map((e) => (
                  <tr key={e.id} role="row" data-testid="feed-row">
                    <td role="cell" data-label="Khối" className="mono num">{e.blockNumber.toString()}</td>
                    <td role="cell" data-label="Loại"><Badge tone={KIND[e.kind].tone}>{KIND[e.kind].label}</Badge></td>
                    <td role="cell" data-label="Chi tiết" className="mono">{eventText(e, tokens, a.address)}</td>
                    <td role="cell" data-label="Người nhận" className="mono">{e.recipient.slice(0, 6)}…{e.recipient.slice(-4)}</td>
                    <td role="cell" data-label="Tx" className="mono">{e.txHash.slice(0, 6)}…{e.txHash.slice(-4)}</td>
                    <td role="cell" data-label="Thời gian">{e.time ? when(new Date(e.time * 1000).toISOString()) : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="muted small">{feed.events.length} sự kiện · hiện 30 mới nhất · cập nhật mỗi {POLL.refetchInterval / 1000}s.</p>
          </div>
        )}
      </Card>
    </section>
  );
}

function FeedBadges({ events }: { events: PoolEvent[] }) {
  const c = { swap: 0, add: 0, remove: 0 };
  for (const e of events) c[e.kind] += 1;
  return <><Badge tone="accent">{c.swap} swap</Badge><Badge tone="ok">{c.add} thêm</Badge><Badge tone="bad">{c.remove} rút</Badge></>;
}

/** Human units of `token` sold, summed over the swap logs. */
function volumeOf(swaps: PoolEvent[], token: TokenInfo): string {
  const sum = swaps.reduce((acc, e) => (e.tokenIn && e.tokenIn.toLowerCase() === token.address.toLowerCase() ? acc + (e.amountIn ?? 0n) : acc), 0n);
  return formatUnits(sum, token.decimals);
}

function PairRow({ base, quote, price, volume, r, a, b, onSwap }: { base: TokenInfo; quote: TokenInfo; price: number; volume: string | null; r?: [bigint, bigint]; a: TokenInfo; b: TokenInfo; onSwap?: () => void }) {
  const liquidity = r ? `${formatUnits(r[0], a.decimals)} ${a.symbol} / ${formatUnits(r[1], b.decimals)} ${b.symbol}` : "…";
  return (
    <tr role="row" data-testid="pair-row">
      <td role="cell" data-label="Cặp"><b>{base.symbol}/{quote.symbol}</b><span className="muted small mono" style={{ display: "block" }}>pool · {base.symbol}</span></td>
      <td role="cell" data-label="Giá" className="num mono">{price ? fmtPrice(price) : "…"}</td>
      <td role="cell" data-label="Khối lượng (từ log)" className="num mono">{volume ?? "…"} {base.symbol}</td>
      <td role="cell" data-label="Thanh khoản" className="num mono">{liquidity}</td>
      <td role="cell" data-label="Thao tác" className="num">{onSwap && <button type="button" className="btn btn-sm" onClick={onSwap}>Giao dịch</button>}</td>
    </tr>
  );
}

/** One row of the quote table: a real contract call (quoteExactInput) for a round amount. */
function QuoteRow({ pool, tokenIn, tokenOut, amount, reserveIn, side }: { pool: Hex; tokenIn: TokenInfo; tokenOut: TokenInfo; amount: string; reserveIn?: bigint; side: "sell" | "buy" }) {
  const q = useReadContractQuote(pool, tokenIn, amount);
  const out = typeof q === "bigint" ? q : null;
  const rate = out ? Number(formatUnits(out, tokenOut.decimals)) / Number(amount) : 0;
  return (
    <tr role="row" data-side={side}>
      <td role="cell" data-label="Bán" className="mono">{amount} {tokenIn.symbol}</td>
      <td role="cell" data-label="Nhận" className={`num mono ${side}`}>{out ? `${formatUnits(out, tokenOut.decimals)} ${tokenOut.symbol}` : q === "error" ? "—" : "…"}</td>
      <td role="cell" data-label="Tỷ giá" className="num mono">{rate ? rate.toLocaleString("vi-VN", { maximumFractionDigits: 6 }) : "—"}</td>
      <td role="cell" data-label="Tác động giá" className="num mono">{out && reserveIn ? `${priceImpactPct(parseUnits(amount, tokenIn.decimals), reserveIn).toFixed(2)}%` : "—"}</td>
    </tr>
  );
}

function useReadContractQuote(pool: Hex, tokenIn: TokenInfo, amount: string): bigint | "error" | undefined {
  const r = useReadContract({ address: pool, abi: poolAbi, functionName: "quoteExactInput", args: [tokenIn.address, parseUnits(amount, tokenIn.decimals)], query: POLL });
  return typeof r.data === "bigint" ? r.data : r.isError ? "error" : undefined;
}

