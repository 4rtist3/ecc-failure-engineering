import { useState } from "react";
import { formatUnits, parseUnits } from "../lib/amount.js";
import { addQuote, lpMinted, lpShareBps, removeQuote } from "../lib/liquidity.js";
import { shortHex } from "../lib/history.js";

export type LiquidityPhase = "idle" | "approving" | "adding" | "removing" | "done" | "error";

export interface LiquidityPanelProps {
  symbols: [string, string];
  /** In pool order (token0, token1). */
  reserveA: bigint;
  reserveB: bigint;
  totalLp: bigint;
  lpBalance: bigint;
  decimalsA: number;
  decimalsB: number;
  /** Owner balances / owner → pool allowances (base units); undefined = still loading. */
  balanceA?: bigint;
  balanceB?: bigint;
  allowanceA?: bigint;
  allowanceB?: bigint;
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
 * fee/rounding note, expected LP, approve for BOTH tokens, and receipt/error states. */
export function LiquidityPanel(p: LiquidityPanelProps) {
  const [input, setInput] = useState("");
  const [pct, setPct] = useState(100);
  const busy = p.phase === "approving" || p.phase === "adding" || p.phase === "removing";

  const parsed = parseAmount(input, p.decimalsA);
  const amtA = parsed.value;
  const noLiquidity = amtA !== null && p.reserveA === 0n;
  const amtB = amtA !== null && !noLiquidity ? addQuote(amtA, p.reserveA, p.reserveB) : null;
  const minted = amtA !== null && amtB !== null ? lpMinted(amtA, amtB, p.reserveA, p.reserveB, p.totalLp) : null;
  const lpToBurn = (p.lpBalance * BigInt(Math.min(100, Math.max(0, pct)))) / 100n;
  const rm = lpToBurn > 0n ? removeQuote(lpToBurn, p.totalLp, p.reserveA, p.reserveB) : null;

  const short = (need: bigint | null, have: bigint | undefined) => need !== null && have !== undefined && have < need;
  const needApprove = short(amtA, p.allowanceA) || short(amtB, p.allowanceB);
  const lowBalance = short(amtA, p.balanceA) || short(amtB, p.balanceB);
  const canAdd = amtA !== null && amtB !== null && !lowBalance;

  return (
    <section aria-label="liquidity">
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
          {minted !== null && p.totalLp > 0n && <p className="muted">LP nhận khoảng <span className="mono">{formatUnits(minted, 18)}</span> · min = lượng đã bỏ 1% trượt giá</p>}
        </div>
      )}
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
      <p className="muted">LP của bạn: <span className="mono" data-testid="lp-balance">{formatUnits(p.lpBalance, 18)}</span>
        {p.totalLp > 0n && <> · {lpShareBps(p.lpBalance, p.totalLp) / 100}% pool</>}</p>
      <div className="row">
        {[25, 50, 100].map((n) => (
          <button key={n} type="button" className={`btn btn-ghost${pct === n ? " active" : ""}`} aria-label={`Rút ${n}%`} disabled={busy} onClick={() => setPct(n)}>{n}%</button>
        ))}
      </div>
      {rm && <p className="muted">Rút {pct}% → khoảng <span className="mono">{formatUnits(rm.amountA, p.decimalsA)} {p.symbols[0]}</span> + <span className="mono">{formatUnits(rm.amountB, p.decimalsB)} {p.symbols[1]}</span> (min bỏ 1%)</p>}
      <button type="button" className="btn" disabled={busy || lpToBurn === 0n} onClick={() => p.onRemove(lpToBurn)}>Rút {pct}% LP</button>

      {p.phase === "done" && <p className="ok" data-testid="lp-receipt">Hoàn tất (có receipt). {p.txHashes?.length ? `Tx: ${p.txHashes.map(shortHex).join(", ")}` : ""}</p>}
      {p.phase === "error" && <p className="alert" role="alert" data-testid="lp-error">{p.error ?? "Lỗi"}</p>}
      {busy && <p className="muted" data-testid="lp-pending">Đang xử lý…</p>}
    </section>
  );
}
