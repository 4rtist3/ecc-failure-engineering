import { useState } from "react";
import { formatUnits, parseUnits } from "../lib/amount.js";
import { addQuote, removeQuote } from "../lib/liquidity.js";

export type LiquidityPhase = "idle" | "approving" | "adding" | "removing" | "done" | "error";

export interface LiquidityPanelProps {
  reserveA: bigint;
  reserveB: bigint;
  totalLp: bigint;
  lpBalance: bigint;
  decimalsA: number;
  decimalsB: number;
  phase: LiquidityPhase;
  error?: string;
  onApprove: () => void;
  onAdd: (amountA: bigint, amountB: bigint) => void;
  onRemove: (lp: bigint) => void;
}

/** U06/UI12: add/remove with min/deadline handled by the caller; shows the pool-ratio quote,
 * fee/rounding note, and approve/receipt/error states. */
export function LiquidityPanel(p: LiquidityPanelProps) {
  const [amountA, setAmountA] = useState("");
  let amountB: bigint | null = null;
  try {
    const a = amountA === "" ? 0n : parseUnits(amountA, p.decimalsA);
    amountB = a > 0n ? addQuote(a, p.reserveA, p.reserveB) : null;
  } catch {
    amountB = null;
  }
  const rm = p.lpBalance > 0n ? removeQuote(p.lpBalance, p.totalLp, p.reserveA, p.reserveB) : null;

  return (
    <section aria-label="liquidity">
      <input aria-label="amountA" value={amountA} onChange={(e) => setAmountA(e.target.value)} />
      {amountB !== null && (
        <p data-testid="add-quote">Cần thêm {formatUnits(amountB, p.decimalsB)} token B (theo tỉ lệ pool, làm tròn xuống)</p>
      )}
      <button type="button" onClick={p.onApprove}>Approve</button>
      <button type="button" disabled={amountB === null}
              onClick={() => amountB !== null && p.onAdd(parseUnits(amountA, p.decimalsA), amountB)}>Thêm thanh khoản</button>
      {rm && <button type="button" onClick={() => p.onRemove(p.lpBalance)}>Rút toàn bộ LP</button>}
      {p.phase === "done" && <p data-testid="lp-receipt">Hoàn tất (có receipt).</p>}
      {p.phase === "error" && <p role="alert" data-testid="lp-error">{p.error ?? "Lỗi"}</p>}
      {(p.phase === "approving" || p.phase === "adding" || p.phase === "removing") && (
        <p data-testid="lp-pending">Đang xử lý…</p>
      )}
    </section>
  );
}
