import { useState } from "react";
import { formatUnits, minAmountOut, parseUnits } from "../../lib/amount.js";
import type { QuoteResult } from "../../lib/quote.js";

export interface TokenInfo { symbol: string; address: string; decimals: number; }

export interface SwapFormProps {
  tokens: [TokenInfo, TokenInfo];
  onQuote: (p: { amountIn: bigint; tokenIn: string }) => Promise<QuoteResult | null>;
  onReview: (r: { amountIn: bigint; minOut: bigint; tokenIn: TokenInfo; tokenOut: TokenInfo }) => void;
}

/** U02/UI07/UI08: amount (decimal→base units), pair, recipient, slippage, deadline, quote block. */
export function SwapForm({ tokens, onQuote, onReview }: SwapFormProps) {
  const [amount, setAmount] = useState("");
  const [flip, setFlip] = useState(false);
  const [slippageBps, setSlippageBps] = useState(50);
  const [error, setError] = useState<string | null>(null);
  const [quote, setQuote] = useState<QuoteResult | null>(null);

  const tokenIn = flip ? tokens[1] : tokens[0];
  const tokenOut = flip ? tokens[0] : tokens[1];

  async function onAmount(value: string) {
    setAmount(value);
    setQuote(null);
    if (value === "") { setError(null); return; }
    let amountIn: bigint;
    try {
      amountIn = parseUnits(value, tokenIn.decimals);
    } catch {
      setError("Số tiền không hợp lệ");
      return;
    }
    if (amountIn === 0n) { setError("Số tiền phải lớn hơn 0"); return; }
    setError(null);
    const q = await onQuote({ amountIn, tokenIn: tokenIn.address });
    if (q) setQuote(q); // null = stale response, ignored (UI07)
  }

  return (
    <section aria-label="swap-form">
      <input aria-label="amount" value={amount} onChange={(e) => onAmount(e.target.value)} />
      <button type="button" onClick={() => setFlip((f) => !f)}>Đổi chiều</button>
      <input aria-label="slippage-bps" type="number" value={slippageBps}
             onChange={(e) => {
               const n = Math.floor(Number(e.target.value));
               setSlippageBps(Number.isFinite(n) ? Math.min(10000, Math.max(0, n)) : 0);
             }} />
      {error && <p role="alert">{error}</p>}
      {quote && (
        <div data-testid="quote-block">
          <span data-testid="quote-out">{formatUnits(quote.amountOut, tokenOut.decimals)}</span>
          <button type="button" onClick={() => onReview({
            amountIn: parseUnits(amount, tokenIn.decimals),
            minOut: minAmountOut(quote.amountOut, slippageBps),
            tokenIn, tokenOut,
          })}>Xem lại</button>
        </div>
      )}
    </section>
  );
}
