export interface ReviewOrder { recipient: string; minOut: string; deadline: string; amountIn: bigint; }
export type ApproveState = "idle" | "pending" | "done";
export type SignState = "idle" | "pending" | "rejected" | "signed";

export interface ReviewPanelProps {
  order: ReviewOrder;
  allowance: bigint;
  approveState: ApproveState;
  signState: SignState;
  onApprove: () => void;
  onSign: () => void;
  onReject: () => void;
}

/** U03/UI03/UI04: show order details, approve as a SEPARATE step (only if allowance is short),
 * sign typed-data, and handle user reject without ever showing "submitted". */
export function ReviewPanel({ order, allowance, approveState, signState, onApprove, onSign, onReject }: ReviewPanelProps) {
  const needsApprove = allowance < order.amountIn && approveState !== "done";
  return (
    <section aria-label="review">
      <dl>
        <dt>Người nhận</dt><dd data-testid="recipient">{order.recipient}</dd>
        <dt>Tối thiểu nhận</dt><dd data-testid="min-out">{order.minOut}</dd>
        <dt>Hạn</dt><dd data-testid="deadline">{order.deadline}</dd>
      </dl>
      {needsApprove ? (
        <button type="button" onClick={onApprove} disabled={approveState === "pending"}>Approve Router</button>
      ) : (
        <button type="button" onClick={onSign} disabled={signState === "pending"}>Ký lệnh</button>
      )}
      <button type="button" onClick={onReject}>Hủy</button>
      {signState === "rejected" && <p role="alert" data-testid="sign-rejected">Bạn đã hủy ký — chưa gửi lệnh.</p>}
    </section>
  );
}
