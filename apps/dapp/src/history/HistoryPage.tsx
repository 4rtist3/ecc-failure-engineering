import type { Hex } from "viem";
import { STATUS_VIEW } from "../lib/lifecycle.js";
import { Badge, Card } from "../ui.js";
import { OrderHistory } from "./OrderHistory.js";

export interface HistoryPageProps { owner: Hex; baseUrl: string; refreshKey?: number | string }

const FLOW = ["received", "validated", "submitted", "confirmed"];

/** "Lịch sử lệnh": the order list of this wallet plus the state machine it moves through. */
export function HistoryPage({ owner, baseUrl, refreshKey }: HistoryPageProps) {
  return (
    <section className="stack" aria-label="history-view">
      <Card title="Vòng đời một lệnh" description="202 'received' chỉ nghĩa là backend đã nhận; chỉ receipt confirmed mới là swap thành công. reverted/rejected/pending_unknown là kết thúc, không tự gửi lại.">
        <div className="flow" aria-label="trạng thái lệnh">
          {FLOW.map((s, i) => (
            <span key={s} style={{ display: "contents" }}>
              <div className="flow-node" style={s === "confirmed" ? { borderColor: "var(--ok)", background: "var(--ok-soft)" } : undefined}>
                <b>{i + 1} · {s}</b><small>{STATUS_VIEW[s].label}</small>
              </div>
              {i < FLOW.length - 1 && <span className="flow-arrow" aria-hidden="true">→</span>}
            </span>
          ))}
        </div>
        <div className="row" style={{ marginTop: ".6rem", marginBottom: 0 }}>
          {(["reverted", "rejected", "pending_unknown"] as const).map((s) => (
            <Badge key={s} tone="bad">{s} — {STATUS_VIEW[s].label}</Badge>
          ))}
        </div>
      </Card>
      <OrderHistory owner={owner} baseUrl={baseUrl} refreshKey={refreshKey} />
    </section>
  );
}
