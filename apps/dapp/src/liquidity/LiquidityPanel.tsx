import { useState } from "react";
import { formatUnits, parseUnits } from "../lib/amount.js";
import { addQuote, lpMinted, removeQuote, sharePercent } from "../lib/liquidity.js";
import { shortHex } from "../lib/history.js";

export type LiquidityPhase = "idle" | "approving" | "adding" | "removing" | "done" | "error";

export interface LiquidityPanelProps {
  symbols: [string, string];
  /** In pool order (token0, token1). undefined = still loading (NOT zero: a remove with unknown reserves has no slippage floor). */
  reserveA?: bigint;
  reserveB?: bigint;
  totalLp?: bigint;
  lpBalance?: bigint;
  decimalsA: number;
  decimalsB: number;
  /** Owner balances / owner → pool allowances (base units); undefined = still loading. */
  balanceA?: bigint;
  balanceB?: bigint;
  allowanceA?: bigint;
  allowanceB?: bigint;
  /** False while the pool's token0 has not been read: the pair order is then a guess, so nothing may be sent.
   *  undefined = the caller does not read token0 at all (tests). */
  orderReady?: boolean;
  phase: LiquidityPhase;
  error?: string;
  txHashes?: string[];
  onApprove: (amountA: bigint, amountB: bigint) => void;
  onAdd: (amountA: bigint, amountB: bigint) => void;
  onRemove: (lp: bigint) => void;
}

/** Parse the amount input into base units; null when empty/invalid/zero. */
export function parseAmount(input: string, decimals: number): { value: bigint | null; error: string | null } {
  if (input === "") return { value: null, error: null };
  const frac = input.split(".")[1] ?? "";
  if (!/^\d+(\.\d+)?$/.test(input) || frac.length > decimals) return { value: null, error: "Số lượng không hợp lệ" };
  const v = parseUnits(input, decimals);
  return { value: v > 0n ? v : null, error: null };
}

/** U06/UI12: add/remove with min/deadline handled by the caller; shows the pool-ratio quote,
 * fee/rounding note, expected LP, approve for BOTH tokens, and receipt/error states.
 * Nothing is offered until the pool data of this pool has actually been read. */
export function LiquidityPanel(p: LiquidityPanelProps) {
  const [input, setInput] = useState("");
  const [pct, setPct] = useState(100);
  const busy = p.phase === "approving" || p.phase === "adding" || p.phase === "removing";

  // M09: "not loaded yet" must never look like zero — a remove built from unknown reserves would carry min0 = min1 = 0.
  // 14B-54: an unknown token0 also counts as "not loaded" — the pair order would be a guess.
  const loaded = p.reserveA !== undefined && p.reserveB !== undefined && p.totalLp !== undefined && p.lpBalance !== undefined && p.orderReady !== false;
  // 14B-55: an unread balance/allowance is not "enough": short() is false for undefined, so without this gate the
  // Add button was enabled before the numbers that justify it existed.
  const known = p.balanceA !== undefined && p.balanceB !== undefined && p.allowanceA !== undefined && p.allowanceB !== undefined;
  const reserveA = p.reserveA ?? 0n;
  const reserveB = p.reserveB ?? 0n;
  const totalLp = p.totalLp ?? 0n;
  const lpBalance = p.lpBalance ?? 0n;

  const parsed = parseAmount(input, p.decimalsA);
  const amtA = parsed.value;
  const noLiquidity = amtA !== null && loaded && reserveA === 0n;
  const amtB = amtA !== null && loaded && !noLiquidity ? addQuote(amtA, reserveA, reserveB) : null;
  const minted = amtA !== null && amtB !== null ? lpMinted(amtA, amtB, reserveA, reserveB, totalLp) : null;
  // N10: the pool rejects a zero-liquidity add (`ConstantProductPool`), so a quote that rounds to zero is not a quote.
  const zeroQuote = (amtB !== null && amtB === 0n) || (minted !== null && totalLp > 0n && minted === 0n);
  const lpToBurn = (lpBalance * BigInt(Math.min(100, Math.max(0, pct)))) / 100n;
  const rm = lpToBurn > 0n && loaded ? removeQuote(lpToBurn, totalLp, reserveA, reserveB) : null;

  const short = (need: bigint | null, have: bigint | undefined) => need !== null && have !== undefined && have < need;
  const needApprove = short(amtA, p.allowanceA) || short(amtB, p.allowanceB);
  const lowBalance = short(amtA, p.balanceA) || short(amtB, p.balanceB);
  const canAdd = loaded && known && amtA !== null && amtB !== null && amtB > 0n && !zeroQuote && !lowBalance;
  const canRemove = loaded && lpToBurn > 0n;

  return (
    <section aria-label="liquidity">
      {!loaded && <p className="muted" data-testid="lp-loading">Đang đọc dữ liệu pool…</p>}
      <h3>Thêm thanh khoản</h3>
      <label className="field">
        <span>Lượng {p.symbols[0]}</span>
        <input className="input" aria-label="amountA" inputMode="decimal" placeholder="0.0" value={input} disabled={busy}
               onChange={(e) => setInput(e.target.value)} />
      </label>
      {parsed.error && <p className="alert" role="alert">{parsed.error}</p>}
      {noLiquidity && <p className="alert" role="alert">Pool chưa có thanh khoản — lần nạp đầu cần cả hai token, không thuộc luồng demo.</p>}
      {amtA !== null && amtB !== null && (
        <div data-testid="add-quote">
          <p>Cần thêm <strong>{formatUnits(amtB, p.decimalsB)} {p.symbols[1]}</strong> (theo tỉ lệ pool, làm tròn xuống)</p>
          {minted !== null && totalLp > 0n && <p className="muted">LP nhận khoảng <span className="mono">{formatUnits(minted, 18)}</span> · min = lượng đã bỏ 1% trượt giá</p>}
        </div>
      )}
      {zeroQuote && <p className="alert" role="alert" data-testid="lp-zero-quote">Lượng này quá nhỏ so với pool — lượng token thứ hai hoặc LP dự kiến làm tròn về 0, hợp đồng sẽ từ chối.</p>}
      {lowBalance && <p className="alert" role="alert" data-testid="lp-low-balance">Số dư không đủ để thêm thanh khoản.</p>}
      <div className="row">
        {needApprove && amtA !== null && amtB !== null && (
          <button type="button" className="btn" disabled={busy || !canAdd} onClick={() => p.onApprove(amtA, amtB)}>
            {p.phase === "approving" ? "Đang approve…" : "Approve token cho Pool"}
          </button>
        )}
        <button type="button" className="btn btn-primary" disabled={busy || !canAdd || needApprove}
                onClick={() => amtA !== null && amtB !== null && p.onAdd(amtA, amtB)}>Thêm thanh khoản</button>
      </div>

      <h3>Rút thanh khoản</h3>
      <p className="muted">LP của bạn: <span className="mono" data-testid="lp-balance">{formatUnits(lpBalance, 18)}</span>
        {totalLp > 0n && <> · {sharePercent(lpBalance, totalLp)}% pool</>}</p>
      <div className="row">
        {[25, 50, 100].map((n) => (
          <button key={n} type="button" className={`btn btn-ghost${pct === n ? " active" : ""}`} aria-label={`Rút ${n}%`} disabled={busy} onClick={() => setPct(n)}>{n}%</button>
        ))}
      </div>
      {rm && <p className="muted">Rút {pct}% → khoảng <span className="mono">{formatUnits(rm.amountA, p.decimalsA)} {p.symbols[0]}</span> + <span className="mono">{formatUnits(rm.amountB, p.decimalsB)} {p.symbols[1]}</span> (min bỏ 1%)</p>}
      <button type="button" className="btn" disabled={busy || !canRemove} onClick={() => p.onRemove(lpToBurn)}>Rút {pct}% LP</button>

      {p.phase === "done" && <p className="ok" data-testid="lp-receipt">Hoàn tất (có receipt). {p.txHashes?.length ? `Tx: ${p.txHashes.map(shortHex).join(", ")}` : ""}</p>}
      {p.phase === "error" && <p className="alert" role="alert" data-testid="lp-error">{p.error ?? "Lỗi"}</p>}
      {busy && <p className="muted" data-testid="lp-pending">Đang xử lý…</p>}
    </section>
  );
}
