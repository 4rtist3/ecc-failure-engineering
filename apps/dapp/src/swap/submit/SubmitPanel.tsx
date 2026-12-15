export type SubmitPhase = "idle" | "encrypting" | "submitting" | "submitted" | "error";

export interface SubmitPanelProps { phase: SubmitPhase; orderHash?: string; error?: string | null; onRetry?: () => void }

/** U04: encrypt + submit progress; retains orderHash. 202 shows "received/waiting", not success. */
export function SubmitPanel({ phase, orderHash, error, onRetry }: SubmitPanelProps) {
  const labels: Record<SubmitPhase, string> = {
    idle: "Chưa gửi",
    encrypting: "Đang mã hóa envelope (ECDH-ES + A256GCM cho receiver)…",
    submitting: "Đang gửi lệnh…",
    submitted: "Đã nhận lệnh — chờ xác nhận (chưa phải swap thành công)",
    error: "Chưa gửi được lệnh",
  };
  return (
    <section className="card" aria-label="submit">
      <h2>Gửi lệnh</h2>
      <p className="stack" style={{ gap: ".3rem", display: "flex", flexWrap: "wrap", alignItems: "center" }}>
        <span className={`badge badge-${phase === "submitted" ? "ok" : phase === "error" ? "bad" : "pending"}`} style={{ textTransform: "none" }}>
          {phase === "error" ? "lỗi" : phase}
        </span>
        <span data-testid="submit-phase">{labels[phase]}</span>
      </p>
      {orderHash && <p>Order hash: <code className="mono wrap" data-testid="order-hash">{orderHash}</code></p>}
      {phase === "error" && (
        <>
          <p className="alert" role="alert" data-testid="submit-error">{error ?? "Lỗi không xác định"}</p>
          <button type="button" className="btn" onClick={onRetry}>Thử gửi lại (cùng order hash — idempotent)</button>
        </>
      )}
    </section>
  );
}
