import type { ReplayState } from "../../lib/submit.js";

export type SubmitPhase = "idle" | "encrypting" | "submitting" | "submitted" | "error";

export interface SubmitPanelProps {
  phase: SubmitPhase;
  orderHash?: string;
  /** The status the backend reported when it accepted the order (a re-sent order may already be terminal). */
  backendStatus?: string;
  error?: string | null;
  /** false for a terminal refusal: re-sending the same signed order cannot succeed, so no retry is offered. */
  retryable?: boolean;
  onRetry?: () => void;
  /** Replay probe: re-send the SAME signed order. Offered only once an order exists and is still signed. */
  onReplay?: () => void;
  replay?: { state: ReplayState; note: string | null };
}

/** U04: encrypt + submit progress; retains orderHash. 202 shows "received/waiting", not success. */
export function SubmitPanel({ phase, orderHash, backendStatus, error, retryable = true, onRetry, onReplay, replay }: SubmitPanelProps) {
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
      {backendStatus && (
        <p className="muted" data-testid="backend-status">Backend báo trạng thái lệnh: <code className="mono">{backendStatus}</code></p>
      )}
      {phase === "error" && (
        <>
          <p className="alert" role="alert" data-testid="submit-error">{error ?? "Lỗi không xác định"}</p>
          {retryable
            ? <button type="button" className="btn" onClick={onRetry}>Thử gửi lại (cùng order hash — idempotent)</button>
            : <p className="muted" data-testid="submit-not-retryable">Gửi lại cùng chữ ký không có tác dụng — hãy ký một lệnh mới.</p>}
        </>
      )}
      {phase === "submitted" && orderHash && onReplay && (
        <div className="stack" style={{ marginTop: ".6rem", gap: ".4rem" }}>
          <button type="button" className="btn" onClick={onReplay} disabled={replay?.state === "pending"} data-testid="replay-button">
            Gửi lại cùng lệnh (thử replay)
          </button>
          {replay?.note && (
            <p className={replay.state === "same" ? "muted" : "alert"} role={replay.state === "same" ? undefined : "alert"} data-testid="replay-note">
              {replay.note}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
