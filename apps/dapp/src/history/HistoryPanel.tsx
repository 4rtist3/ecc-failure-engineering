import { STATUS_VIEW, isSuccess } from "../lib/lifecycle.js";

export interface HistoryPanelProps {
  orderHash: string;
  status: string;
  steps?: { approve?: string; sign?: string; submit?: string; receipt?: string };
  onRefresh: (hash: string) => void;
}

/** U05/UI05/UI06: approve/sign/submit/receipt steps, order status (202≠success), refresh by hash. */
export function HistoryPanel({ orderHash, status, steps, onRefresh }: HistoryPanelProps) {
  const view = STATUS_VIEW[status];
  return (
    <section aria-label="history">
      <p data-testid="order-hash">{orderHash}</p>
      <ul>
        <li data-testid="step-approve">Approve: {steps?.approve ?? "—"}</li>
        <li data-testid="step-sign">Sign: {steps?.sign ?? "—"}</li>
        <li data-testid="step-submit">Submit: {steps?.submit ?? "—"}</li>
        <li data-testid="step-receipt">Receipt: {steps?.receipt ?? "—"}</li>
      </ul>
      <p data-testid="order-status">{view?.label ?? status}</p>
      {isSuccess(status) && <span data-testid="swap-success" />}
      <button type="button" onClick={() => onRefresh(orderHash)}>Làm mới trạng thái</button>
    </section>
  );
}
