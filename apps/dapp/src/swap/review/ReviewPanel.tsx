export interface ReviewOrder { recipient: string; minOut: string; deadline: string; amountIn: bigint; deadlineUnix?: bigint }
export type ApproveState = "idle" | "pending" | "done";
export type SignState = "idle" | "pending" | "rejected" | "signed";

export interface ReviewPanelProps {
  order: ReviewOrder;
  /** null while the on-chain allowance is still being read. */
  allowance: bigint | null;
  approveState: ApproveState;
  signState: SignState;
  amountInLabel?: string;
  minOutLabel?: string;
  error?: string | null;
  onApprove: () => void;
  onSign: () => void;
  onReject: () => void;
  /** After signing: start a fresh order (the signed one can no longer be edited, only re-sent). */
  onNewOrder?: () => void;
}

/** U03/UI03/UI04: show order details, approve as a SEPARATE step (only if allowance is short),
 * sign typed-data, and handle user reject without ever showing "submitted".
 * Once signed, the panel is read-only: it renders the signed snapshot and offers only "Lệnh mới". */
export function ReviewPanel(p: ReviewPanelProps) {
  const signed = p.signState === "signed";
  const needsApprove = p.allowance !== null && p.allowance < p.order.amountIn && p.approveState !== "done";
  const checking = p.allowance === null;
  const minOut = p.minOutLabel ?? p.order.minOut;
  return (
    <section className="card" aria-label="review">
      <h2>Xem lại trước khi ký</h2>
      <p className="muted">Chữ ký EIP-712 cho phép Router chuyển đúng lượng token dưới đây. Approve là một giao dịch on-chain riêng, không thay thế bằng chữ ký lệnh.</p>
      <dl className="kv">
        <dt>Bạn trả</dt><dd className="mono" data-testid="amount-in">{p.amountInLabel ?? p.order.amountIn.toString()}</dd>
        <dt>Người nhận</dt><dd className="mono wrap" data-testid="recipient">{p.order.recipient}</dd>
        <dt>Tối thiểu nhận</dt><dd className="mono" data-testid="min-out">{minOut}</dd>
        <dt>Hạn</dt><dd className="mono" data-testid="deadline">{p.order.deadline}</dd>
      </dl>
      {signed && <p className="muted" data-testid="signed-snapshot">Các giá trị trên là snapshot đã ký — không thể sửa; gửi lại chính lệnh này là idempotent.</p>}
      {!signed && checking && <p className="muted" data-testid="allowance-loading">Đang đọc allowance trên chain…</p>}
      {signed ? (
        <div className="row" style={{ marginBottom: 0 }}>
          {p.onNewOrder && <button type="button" className="btn btn-ghost" onClick={p.onNewOrder}>Lệnh mới</button>}
        </div>
      ) : (
        <>
          {needsApprove ? (
            <>
              <button type="button" className="btn btn-primary" onClick={p.onApprove} disabled={p.approveState === "pending"}>
                {p.approveState === "pending" ? "Đang chờ receipt approve…" : "Approve Router"}
              </button>
              <p className="muted">Approve đúng lượng {p.amountInLabel ?? p.order.amountIn.toString()} cho Router, không cấp max.</p>
            </>
          ) : (
            <button type="button" className="btn btn-primary" onClick={p.onSign} disabled={p.signState === "pending" || checking}>
              {p.signState === "pending" ? "Đang chờ ký trong ví…" : "Ký lệnh"}
            </button>
          )}
          <div className="row" style={{ marginBottom: 0 }}>
            <button type="button" className="btn btn-ghost" onClick={p.onReject}>Hủy</button>
          </div>
        </>
      )}
      {p.error && <p className="alert" role="alert" data-testid="review-error">{p.error}</p>}
      {p.signState === "rejected" && <p className="alert" role="alert" data-testid="sign-rejected">Bạn đã hủy ký — chưa gửi lệnh.</p>}
    </section>
  );
}
