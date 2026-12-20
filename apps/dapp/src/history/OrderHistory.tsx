import { useEffect, useRef, useState } from "react";
import type { Hex } from "viem";
import { useSession } from "../auth/useSession.js";
import { fetchOrder, fetchOrders, shortHex, type OrderSummary } from "../lib/history.js";
import { STATUS_VIEW, statusTone } from "../lib/lifecycle.js";

export interface OrderHistoryProps {
  owner: Hex;
  baseUrl: string;
  /** Bump to refetch immediately (e.g. right after a new order was accepted). */
  refreshKey?: number | string;
  pollMs?: number;
}

type State = { loading: true } | { loading: false; items: OrderSummary[]; error: string | null };

/** Read-only list of this owner's orders (GET /wallets/:address/orders). Polls so the demo can watch
 * received → submitted → confirmed without pressing anything. */
export function OrderHistory({ owner, baseUrl, refreshKey, pollMs = 5000 }: OrderHistoryProps) {
  const [state, setState] = useState<State>({ loading: true });
  const { token } = useSession(); // refetch right after login/logout
  const [selected, setSelected] = useState<OrderSummary | null>(null);
  const pickSeq = useRef(0);
  const pickCtrl = useRef<AbortController | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      try {
        const items = await fetchOrders(baseUrl, owner, 20, ctrl.signal);
        if (!ctrl.signal.aborted) setState({ loading: false, items, error: null });
      } catch (e) {
        if (!ctrl.signal.aborted) setState((s) => ({ loading: false, items: s.loading ? [] : s.items, error: (e as Error).message }));
      } finally {
        if (!ctrl.signal.aborted) timer = setTimeout(() => void load(), pollMs);
      }
    };
    void load();
    return () => { ctrl.abort(); if (timer) clearTimeout(timer); };
  }, [owner, baseUrl, refreshKey, pollMs, token]);

  async function pick(o: OrderSummary) {
    // 14B-58: click A, then B quickly — if A's GET resolves last it must NOT overwrite B's details. The sequence
    // number (and the aborted request) makes the last click the only one allowed to write.
    pickCtrl.current?.abort();
    const ctrl = new AbortController();
    pickCtrl.current = ctrl;
    const mine = ++pickSeq.current;
    setSelected(o);
    try {
      const detail = await fetchOrder(baseUrl, o.orderHash, ctrl.signal);
      if (mine === pickSeq.current) setSelected(detail);
    } catch {
      /* keep the list row; details stay as-is */
    }
  }

  const when = (iso: string) => (iso ? new Date(iso).toLocaleString("vi-VN", { timeZone: "UTC", timeZoneName: "short" }) : "—");
  const list = state.loading ? null : state;

  return (
    <section className="card" aria-label="order-history">
      <h2>Lịch sử lệnh của ví</h2>
      {state.loading && <p className="muted" data-testid="history-loading">Đang tải lịch sử…</p>}
      {list && list.error && <p className="alert" role="alert" data-testid="history-error">Không tải được lịch sử: {list.error}</p>}
      {list && !list.error && list.items.length === 0 && (
        <p className="muted" data-testid="history-empty">Chưa có lệnh nào — gửi lệnh đầu tiên ở trên.</p>
      )}
      {list && !list.error && list.items.length > 0 && (
        <div className="table-wrap">
          <table className="table cards" role="table">
            <caption className="visually-hidden">Lịch sử lệnh của ví: hash, trạng thái, lượng vào, lượng ra, tx và thời gian.</caption>
            <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Order hash</th><th scope="col" role="columnheader">Trạng thái</th><th scope="col" role="columnheader">amountIn</th><th scope="col" role="columnheader">amountOut</th><th scope="col" role="columnheader">Tx</th><th scope="col" role="columnheader">Thời gian (UTC)</th></tr></thead>
            <tbody role="rowgroup">
              {list.items.map((o) => (
                <tr key={o.orderHash} role="row" data-testid="history-row">
                  <td role="cell" data-label="Order hash"><button type="button" className="link mono" onClick={() => void pick(o)}>{shortHex(o.orderHash)}</button></td>
                  <td role="cell" data-label="Trạng thái"><span className={`badge badge-${statusTone(o.status)}`}>{STATUS_VIEW[o.status]?.label ?? o.status}</span></td>
                  <td role="cell" data-label="amountIn" className="mono">{o.amountIn ?? "—"}</td>
                  <td role="cell" data-label="amountOut" className="mono">{o.amountOut ?? "—"}</td>
                  <td role="cell" data-label="Tx" className="mono">{o.txHash ? shortHex(o.txHash) : "—"}</td>
                  <td role="cell" data-label="Thời gian (UTC)">{when(o.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted">Số lượng hiển thị ở đơn vị gốc (base units). Một order hash map đúng một receipt.</p>
        </div>
      )}
      {selected && (
        <div className="detail" data-testid="history-detail">
          <p className="mono wrap">Order: {selected.orderHash}</p>
          <p className="mono wrap">Tx: {selected.txHash ?? "—"}</p>
          {selected.reason && <p>Lý do: {selected.reason}</p>}
          <button type="button" className="btn btn-ghost" onClick={() => setSelected(null)}>Đóng</button>
        </div>
      )}
    </section>
  );
}
