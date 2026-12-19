import { STATUS_VIEW, isSuccess, statusTone } from "../lib/lifecycle.js";
import { shortHex } from "../lib/history.js";

export interface HistoryPanelProps {
  orderHash: string;
  status: string;
  txHash?: string | null;
  reason?: string | null;
  /** true while the backend cannot be reached; the status shown is the last known one. */
  offline?: boolean;
  /** true once auto-polling reached its horizon; the status shown is the last known one — refresh to read again. */
  stalled?: boolean;
  steps?: { approve?: string; sign?: string; submit?: string; receipt?: string };
  onRefresh: (hash: string) => void;
}

const done = (detail?: string): "done" | "todo" => (detail && detail !== "—" ? "done" : "todo");

/** U05/UI05/UI06: approve/sign/submit/receipt steps, order status (202≠success), refresh by hash. */
export function HistoryPanel({ orderHash, status, txHash, reason, offline, stalled, steps, onRefresh }: HistoryPanelProps) {
  const view = STATUS_VIEW[status];
  return (
    <section className="card" aria-label="history">
      <h2>Trạng thái lệnh</h2>
      <p className="mono wrap" data-testid="order-hash">{orderHash}</p>
      <ol className="steps">
        <li data-testid="step-approve" data-state={done(steps?.approve)}>Approve: {steps?.approve ?? "—"}</li>
        <li data-testid="step-sign" data-state={done(steps?.sign)}>Ký EIP-712: {steps?.sign ?? "—"}</li>
        <li data-testid="step-submit" data-state={done(steps?.submit)}>Gửi backend: {steps?.submit ?? "—"}</li>
        <li data-testid="step-receipt" data-state={done(steps?.receipt)}>Receipt trên chain: {steps?.receipt ?? "—"}</li>
      </ol>
      <p><span className={`badge badge-${statusTone(status)}`} data-testid="order-status">{view?.label ?? status}</span> <span className="mono muted">({status})</span></p>
      {txHash && <p className="mono wrap">Tx: <span data-testid="tx-hash">{txHash}</span> <span className="muted">({shortHex(txHash)})</span></p>}
      {reason && <p className="muted" data-testid="order-reason">Lý do: {reason}</p>}
      {offline && <p className="alert" role="alert" data-testid="poll-offline">Mất kết nối backend — đang thử lại, giữ trạng thái đã biết.</p>}
      {stalled && <p className="alert" role="alert" data-testid="poll-stalled">Lệnh vẫn chưa ngã ngũ sau thời gian theo dõi tự động — bấm "Làm mới trạng thái" để đọc lại.</p>}
      {isSuccess(status) && <p className="ok" data-testid="swap-success">Swap đã được xác nhận trên chain.</p>}
      <button type="button" className="btn" onClick={() => onRefresh(orderHash)}>Làm mới trạng thái</button>
    </section>
  );
}
