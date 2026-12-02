export type SubmitPhase = "idle" | "encrypting" | "submitting" | "submitted";

export interface SubmitPanelProps { phase: SubmitPhase; orderHash?: string; }

/** U04: encrypt + submit progress; retains orderHash. 202 shows "received/waiting", not success. */
export function SubmitPanel({ phase, orderHash }: SubmitPanelProps) {
  const labels: Record<SubmitPhase, string> = {
    idle: "Chưa gửi",
    encrypting: "Đang mã hóa envelope…",
    submitting: "Đang gửi lệnh…",
    submitted: "Đã nhận lệnh — chờ xác nhận (chưa phải swap thành công)",
  };
  return (
    <section aria-label="submit">
      <p data-testid="submit-phase">{labels[phase]}</p>
      {orderHash && <p data-testid="order-hash">{orderHash}</p>}
    </section>
  );
}
