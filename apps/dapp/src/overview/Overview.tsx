import { BACKEND_URL, labChain } from "../chain.js";
import { isFaultProfile, type AppConfig } from "../lib/config.js";
import { newestFirst, type LabRun } from "../lib/labRuns.js";
import type { LabBundleState } from "../lab/useLabBundle.js";
import { TRACKS } from "../lab/trackInfo.js";
import { Badge, Card, Icon } from "../ui.js";
import { DemoCard } from "../demo/DemoGuide.js";
import type { DemoState } from "../demo/demoScenario.js";

export type ConfigState = { kind: "loading" } | { kind: "ready"; config: AppConfig } | { kind: "error"; message: string };
export type View = "overview" | "market" | "swap" | "liquidity" | "history" | "lab";

export interface OverviewProps {
  config: ConfigState;
  lab: LabBundleState;
  onNavigate: (view: View) => void;
  onRetry: () => void;
  /** The built-in demo script (drawer) and this session's progress in it. */
  demo: DemoState;
  onOpenDemo: () => void;
}

const LOOP_TRACKS = ["D", "E", "F", "G"];

function latestCycle(runs: LabRun[], track: string): LabRun | undefined {
  return newestFirst(runs.filter((r) => r.track === track && r.profile === "cycle"))[0];
}

/** Console landing: what the project proves (fault on → attack → parameter change → the same attack fails),
 *  with the numbers read from the real evidence bundle, plus how an order crosses the system and how the
 *  operator runs the loop. Nothing here writes: no run is started and no fault is switched from the UI. */
export function Overview({ config, lab, onNavigate, onRetry, demo, onOpenDemo }: OverviewProps) {
  const runs = lab.kind === "ready" ? lab.data.runs : [];
  const cycles = runs.filter((r) => r.profile === "cycle");
  const verified = cycles.filter((r) => r.outcome === "fixed_verified").length;
  const through = runs.filter((r) => isFaultProfile(r.profile) && r.attack_succeeded === true).length;
  const blocked = runs.filter((r) => r.profile === "fixed" && r.attack_succeeded === false).length;
  const pending = lab.kind === "empty" ? "Chưa có bằng chứng: chạy make cycle" : lab.kind === "error" ? "Không tải được bộ bằng chứng" : "Đang tải bằng chứng…";

  return (
    <section className="stack" aria-label="overview">
      {config.kind === "error" && (
        <div className="banner" role="alert">
          <Icon name="alert" size={18} />
          <div>
            <b>Không kết nối được API.</b>
            <div className="small">Kiểm tra backend ở <code className="mono">{BACKEND_URL}</code> (xem <code className="mono">scripts/backend/smoke.sh</code>) rồi thử lại.</div>
          </div>
          <button type="button" className="btn" onClick={onRetry}>Thử lại</button>
        </div>
      )}

      <Card title="Hệ thống có sẵn lỗi, tấn công, đổi parameter, cùng tấn công phải thất bại"
            description="Mỗi cấu hình lỗi là một file parameter tắt đúng một control. Tấn công giữ nguyên ở cả hai lần, nên khác biệt trước và sau chỉ ra lỗi nằm ở đâu và đã bị chặn thế nào."
            actions={<button type="button" className="btn btn-sm" onClick={() => onNavigate("lab")}><Icon name="flask" size={14} /> Xem kết quả</button>}>
        <ol className="loop" data-testid="overview-loop">
          <li className="loop-step hit">
            <span className="loop-num" aria-hidden="true">1</span>
            <b>Bật lỗi</b>
            <span>Bốn cấu hình, mỗi cấu hình tắt một control: SEC-C01, SEC-N01, SEC-F01, SEC-V01.</span>
          </li>
          <li className="loop-step hit">
            <span className="loop-num" aria-hidden="true">2</span>
            <b>Tấn công bản lỗi</b>
            {lab.kind === "ready"
              ? <><span className="loop-kpi">{through} run xuyên qua</span><span>Hồi được khóa (D, E), đo được timing (F), chữ ký sai vẫn được nhận (G).</span></>
              : <span>{pending}</span>}
          </li>
          <li className="loop-step">
            <span className="loop-num" aria-hidden="true">3</span>
            <b>Đổi parameter</b>
            <span><code>&lt;track&gt;.yaml</code> thành <code>fixed.yaml</code>. Không đổi tấn công, corpus, seed hay ngân sách.</span>
          </li>
          <li className="loop-step pass">
            <span className="loop-num" aria-hidden="true">4</span>
            <b>Tấn công lại thất bại</b>
            {lab.kind === "ready"
              ? <><span className="loop-kpi">{verified} / {cycles.length} vòng lặp đã xác minh</span><span>{blocked} run trên bản vá chặn được cùng tấn công.</span></>
              : <span>Verdict <code>fixed_verified</code> hiện ở đây khi có bằng chứng.</span>}
          </li>
        </ol>
        <div className="verdicts" data-testid="overview-track-chips">
          {LOOP_TRACKS.map((t) => {
            const c = lab.kind === "ready" ? latestCycle(lab.data.runs, t) : undefined;
            return (
              <span key={t} className={`track-chip${c?.outcome === "fixed_verified" ? " ok" : ""}`} data-testid={`overview-verdict-${t}`}>
                <span className="letter">{t}</span>
                {c ? <span className="mono">{c.outcome}</span> : <span>chưa có vòng lặp</span>}
              </span>
            );
          })}
          <span className="muted small" style={{ alignSelf: "center", marginLeft: "auto" }} data-testid="overview-profile">
            Đang phục vụ: {config.kind === "ready" ? <b className={`profile-${config.config.profile}`}>{config.config.profile}</b> : "—"} · chain <span data-testid="overview-chain">{labChain.id}</span>
          </span>
        </div>
      </Card>

      <div className="grid two">
        <Card title="Lỗi ECC nằm ở đâu" description="Bốn điểm gắn lỗi, mỗi điểm một parameter, cùng giá trị ở bản lỗi và bản vá.">
          <div className="table-wrap">
            <table className="table cards" role="table">
              <caption className="visually-hidden">Bốn điểm gắn lỗi: tham số, control bị tắt, giá trị ở bản lỗi và giá trị ở bản vá.</caption>
              <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Track</th><th scope="col" role="columnheader">Điểm gắn lỗi</th><th scope="col" role="columnheader">Control</th><th scope="col" role="columnheader">Bản lỗi</th><th scope="col" role="columnheader">Bản vá</th></tr></thead>
              <tbody role="rowgroup">
                {LOOP_TRACKS.map((t) => {
                  const i = TRACKS[t];
                  return (
                    <tr key={t} role="row" data-testid={`overview-fault-${t}`}>
                      <td role="cell" data-label="Track"><span className={`track-letter sm t-${t}`}>{t}</span></td>
                      <td role="cell" data-label="Điểm gắn lỗi">
                        <span className="mono">{i.parameter}</span>
                        <div className="muted small">{i.title}</div>
                      </td>
                      <td role="cell" data-label="Control" className="mono">{i.control}</td>
                      <td role="cell" data-label="Bản lỗi"><Badge tone="bad" className="mono">{i.vulnerable}</Badge></td>
                      <td role="cell" data-label="Bản vá"><Badge tone="ok" className="mono">{i.fixed}</Badge></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Một lệnh swap đi qua đâu" description="Ví chỉ ký; gas do relayer trả; hợp đồng tự kiểm tra trước khi thực hiện.">
          <div className="flow" aria-label="luồng lệnh">
            <div className="flow-node"><b>Ví</b><small>Ký EIP-712 (SwapOrder, 8 trường). Khóa không rời ví.</small></div>
            <span className="flow-arrow" aria-hidden="true">›</span>
            <div className="flow-node hi"><b>DApp</b><small>Mã hóa thành envelope JWE: ECDH-ES + A256GCM, receiver P-256.</small></div>
            <span className="flow-arrow" aria-hidden="true">›</span>
            <div className="flow-node hi"><b>Backend API</b><small>Giải mã, kiểm orderHash; gửi lại không tạo lệnh mới.</small></div>
            <span className="flow-arrow" aria-hidden="true">›</span>
            <div className="flow-node"><b>Relayer</b><small>Gửi tx và trả gas; một relayer giữ lock toàn DB.</small></div>
            <span className="flow-arrow" aria-hidden="true">›</span>
            <div className="flow-node"><b>Router</b><small>Tự kiểm signer, domain, nonce, deadline, minOut; revert nguyên tử.</small></div>
          </div>
          <p className="muted small" style={{ marginTop: ".7rem" }}>Indexer dựng lại trạng thái lệnh từ event và receipt, có checkpoint và dedupe.</p>
          <div className="row" style={{ marginTop: ".8rem" }}>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate("swap")}><Icon name="swap" size={16} /> Mở trang Giao dịch</button>
            <button type="button" className="btn" onClick={() => onNavigate("market")}><Icon name="layers" size={16} /> Thị trường</button>
          </div>
        </Card>
      </div>

      <div className="grid two">
        <Card title="Chạy vòng kiểm chứng" description="Lệnh terminal của người vận hành. Tấn công không bao giờ đọc file parameter.">
          <ol className="steps-list">
            <li><div><b>Xem lỗi đang bật</b><p><code>cat deploy/profiles/D_missing_validation.yaml</code></p></div></li>
            <li><div><b>Tấn công bản lỗi</b><p><code>make run-track TRACK=D PROFILE=D_missing_validation</code></p></div></li>
            <li><div><b>Chạy cả vòng, cùng tấn công</b><p><code>make cycle TRACK=D</code>; E, F, G tương tự. Verdict <code>fixed_verified</code> là đạt.</p></div></li>
            <li><div><b>Đưa bằng chứng vào console</b><p><code>make dashboard</code> rồi build lại DApp.</p></div></li>
            <li><div><b>Kiểm thử lại toàn bộ</b><p><code>make test-all</code> và <code>make test-slow</code>.</p></div></li>
          </ol>
        </Card>
        <DemoCard state={demo} onOpen={onOpenDemo} />
      </div>
    </section>
  );
}
