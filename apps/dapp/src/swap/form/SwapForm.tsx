import { useRef, useState } from "react";
import { formatUnits, minAmountOut, parseUnits } from "../../lib/amount.js";
import type { QuoteResult } from "../../lib/quote.js";
import type { TokenInfo } from "../../lib/config.js";
import { TokenIcon } from "../../ui.js";

export type { TokenInfo } from "../../lib/config.js";

/** Everything the review panel needs to show — and everything the form needs to come back to the same draft. */
export interface ReviewRequest {
  amountIn: bigint; minOut: bigint; amountOut: bigint; slippageBps: number;
  tokenIn: TokenInfo; tokenOut: TokenInfo; quoteBlock: bigint;
}

export interface SwapFormProps {
  tokens: [TokenInfo, TokenInfo];
  /** Token balances in base units, keyed by lowercase token address (a flipped pair must read the other token). */
  balances?: Record<string, bigint | null>;
  /** Locks every control that could change the quote (review is open): the panel must show what will be signed. */
  disabled?: boolean;
  /** The review in progress. After a remount (the session survives a view change, this component's state does not)
   *  the form must show the very draft that is being reviewed — never an empty one that contradicts the panel. */
  initial?: ReviewRequest | null;
  onQuote: (p: { amountIn: bigint; tokenIn: string }) => Promise<QuoteResult | null>;
  onReview: (r: ReviewRequest) => void;
}

const SLIPPAGE_PRESETS = [
  { bps: 10, label: "0.1%" },
  { bps: 50, label: "0.5%" },
  { bps: 100, label: "1%" },
];

/** U02/UI07/UI08: amount (decimal→base units), pair, slippage, quote block with the backend block number.
 *  Two token cards with a flip button between them; the "receive" card is the live quote. */
export function SwapForm({ tokens, balances, disabled, initial, onQuote, onReview }: SwapFormProps) {
  const [amount, setAmount] = useState(() => (initial ? formatUnits(initial.amountIn, initial.tokenIn.decimals) : ""));
  const [flip, setFlip] = useState(() => !!initial && initial.tokenIn.address.toLowerCase() === tokens[1].address.toLowerCase());
  const [slippageBps, setSlippageBps] = useState(initial?.slippageBps ?? 50);
  const [error, setError] = useState<string | null>(null);
  const [quote, setQuote] = useState<QuoteResult | null>(() => (initial ? { amountOut: initial.amountOut, blockNumber: initial.quoteBlock } : null));
  const [quoteState, setQuoteState] = useState<"idle" | "loading" | "ready" | "error">(initial ? "ready" : "idle");
  const seq = useRef(0); // local guard: a late stale answer must not clobber a newer quote

  const tokenIn = flip ? tokens[1] : tokens[0];
  const tokenOut = flip ? tokens[0] : tokens[1];
  // N03: the balance is looked up by the address of the token actually being spent, never by position.
  const balanceIn = balances ? (balances[tokenIn.address.toLowerCase()] ?? null) : null;

  async function quoteFor(value: string, flipped: boolean) {
    const mine = ++seq.current;
    setQuote(null);
    setQuoteState("idle");
    if (value === "") { setError(null); return; }
    const inTok = flipped ? tokens[1] : tokens[0];
    let amountIn: bigint;
    try {
      amountIn = parseUnits(value, inTok.decimals);
    } catch {
      setError("Số tiền không hợp lệ");
      return;
    }
    if (amountIn === 0n) { setError("Số tiền phải lớn hơn 0"); return; }
    setError(null);
    setQuoteState("loading");
    let q: QuoteResult | null;
    try {
      q = await onQuote({ amountIn, tokenIn: inTok.address });
    } catch {
      if (mine === seq.current) setQuoteState("error");
      return;
    }
    if (mine !== seq.current) return; // stale: a newer request owns the form
    if (q) { setQuote(q); setQuoteState("ready"); } else setQuoteState("idle");
  }

  const onAmount = (value: string) => { if (disabled) return; setAmount(value); void quoteFor(value, flip); };
  const onFlip = () => { if (disabled) return; const next = !flip; setFlip(next); void quoteFor(amount, next); };

  let amountIn: bigint | null = null;
  try { amountIn = amount ? parseUnits(amount, tokenIn.decimals) : null; } catch { amountIn = null; }
  const minOut = quote && amountIn ? minAmountOut(quote.amountOut, slippageBps) : null;
  const zeroMinOut = minOut !== null && minOut <= 0n;
  const rate = quote && amountIn
    ? Number(formatUnits(quote.amountOut, tokenOut.decimals)) / Number(formatUnits(amountIn, tokenIn.decimals))
    : null;
  const short = amountIn !== null && balanceIn !== null && amountIn > balanceIn;

  return (
    <section aria-label="swap-form">
      {/* Exchange-style side switch over the same flip: buying the base token means paying with the other one. */}
      <div className="side-tabs" role="group" aria-label="chiều lệnh">
        <button type="button" className="buy" aria-pressed={flip} disabled={disabled} onClick={() => { if (!flip) onFlip(); }}>Mua {tokens[0].symbol}</button>
        <button type="button" className="sell" aria-pressed={!flip} disabled={disabled} onClick={() => { if (flip) onFlip(); }}>Bán {tokens[0].symbol}</button>
      </div>
      <div className={`token-card${short ? " short" : ""}`}>
        <div className="tc-head">
          <span>Bạn trả <strong data-testid="token-in">{tokenIn.symbol}</strong></span>
          {balanceIn !== null && (
            <span>
              Số dư <span className="mono" data-testid="balance-in">{formatUnits(balanceIn, tokenIn.decimals)}</span>{" "}
              <button type="button" className="link" disabled={disabled} onClick={() => onAmount(formatUnits(balanceIn, tokenIn.decimals))}>Tối đa</button>
            </span>
          )}
        </div>
        <div className="tc-body">
          <input className="input input-xl" aria-label="amount" inputMode="decimal" placeholder="0.0" value={amount} disabled={disabled}
                 onChange={(e) => onAmount(e.target.value)} />
          <span className="token-tag"><TokenIcon symbol={tokenIn.symbol} size={18} /> {tokenIn.symbol}</span>
        </div>
      </div>

      <div className="swap-mid">
        <button type="button" className="flip" aria-label="Đổi chiều" title="Đổi chiều" disabled={disabled} onClick={onFlip}>⇅</button>
      </div>

      <div className="token-card">
        <div className="tc-head">
          <span>Nhận (ước tính) <strong data-testid="token-out">{tokenOut.symbol}</strong></span>
          <span>phí 0,30%</span>
        </div>
        <div className="tc-body">
          <span className={`est mono${quote ? "" : " pending"}`} data-testid="est-out" aria-live="polite">
            {quoteState === "loading" ? "…" : quote ? formatUnits(quote.amountOut, tokenOut.decimals) : "0"}
          </span>
          <span className="token-tag"><TokenIcon symbol={tokenOut.symbol} size={18} /> {tokenOut.symbol}</span>
        </div>
      </div>

      <div className="slippage">
        <span className="muted small">Trượt giá tối đa</span>
        {SLIPPAGE_PRESETS.map((p) => (
          <button key={p.bps} type="button" className={`btn btn-sm${slippageBps === p.bps ? " active" : ""}`} aria-pressed={slippageBps === p.bps}
                  disabled={disabled} onClick={() => setSlippageBps(p.bps)}>{p.label}</button>
        ))}
        <input className="input" aria-label="slippage-bps" type="number" min={0} max={10000} value={slippageBps} disabled={disabled}
               onChange={(e) => {
                 const n = Math.floor(Number(e.target.value));
                 setSlippageBps(Number.isFinite(n) ? Math.min(10000, Math.max(0, n)) : 0);
               }} />
        <span className="muted small">bps</span>
      </div>

      {error && <p className="alert" role="alert">{error}</p>}
      {quoteState === "loading" && <p className="muted" data-testid="quote-loading">Đang lấy quote…</p>}
      {quoteState === "error" && <p className="alert" role="alert" data-testid="quote-error">Không lấy được quote từ backend. Kiểm tra backend rồi nhập lại.</p>}
      {short && <p className="alert" role="alert" data-testid="amount-exceeds-balance">Vượt số dư {tokenIn.symbol} hiện có.</p>}
      {quote && (
        <div className="quote" data-testid="quote-block">
          <div className="quote-row">
            <span className="muted">Nhận khoảng</span>
            <span><strong data-testid="quote-out">{formatUnits(quote.amountOut, tokenOut.decimals)}</strong> {tokenOut.symbol}</span>
          </div>
          <div className="quote-row">
            <span className="muted">Tối thiểu nhận (trừ {slippageBps} bps)</span>
            <span className="mono">{minOut !== null ? formatUnits(minOut, tokenOut.decimals) : "—"} {tokenOut.symbol}</span>
          </div>
          <div className="quote-row">
            <span className="muted">Tỷ giá</span>
            <span className="mono">1 {tokenIn.symbol} ≈ {rate !== null && Number.isFinite(rate) ? rate.toLocaleString("vi-VN", { maximumFractionDigits: 6 }) : "—"} {tokenOut.symbol}</span>
          </div>
          <div className="quote-row">
            <span className="muted">Quote tại block</span>
            <span><span className="mono" data-testid="quote-block-number">{quote.blockNumber.toString()}</span></span>
          </div>
          {zeroMinOut && <p className="alert" role="alert" data-testid="min-out-zero">minAmountOut = 0 — từ chối ký; tăng slippage hoặc lượng vào.</p>}
          <p className="muted small" style={{ margin: 0 }}>Quote không bảo đảm thực thi; minOut rào trượt giá.</p>
          <div className="quote-actions">
            <button type="button" className={`btn ${flip ? "btn-buy" : "btn-sell"}`} disabled={disabled || minOut === null || zeroMinOut} onClick={() => {
              if (minOut === null || minOut <= 0n) return;
              onReview({
                amountIn: parseUnits(amount, tokenIn.decimals),
                minOut,
                amountOut: quote.amountOut,
                slippageBps,
                tokenIn, tokenOut, quoteBlock: quote.blockNumber,
              });
            }}>Xem lại</button>
          </div>
        </div>
      )}
    </section>
  );
}
