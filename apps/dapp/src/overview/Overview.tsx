import { BACKEND_URL, labChain } from "../chain.js";
import { isFaultProfile, type AppConfig } from "../lib/config.js";
import { newestFirst, type LabRun } from "../lib/labRuns.js";
import type { LabBundleState } from "../lab/useLabBundle.js";
import { TRACKS } from "../lab/trackInfo.js";
import { Badge, Card, Dot, Icon } from "../ui.js";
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

/** Landing view: what the project proves (the fault → attack → parameter change → failed attack loop),
 *  with the numbers read from the real evidence bundle, plus how the swap system is wired. Nothing here
 *  writes: no run is started and no fault is switched from the UI. */
export function Overview({ config, lab, onNavigate, onRetry, demo, onOpenDemo }: OverviewProps) {
  const runs = lab.kind === "ready" ? lab.data.runs : [];
  const cycles = runs.filter((r) => r.profile === "cycle");
  const verified = cycles.filter((r) => r.outcome === "fixed_verified").length;
  const through = runs.filter((r) => isFaultProfile(r.profile) && r.attack_succeeded === true).length;
  const blocked = runs.filter((r) => r.profile === "fixed" && r.attack_succeeded === false).length;

  const backend = config.kind === "ready" ? { tone: "ok" as const, text: "đang chạy" }
    : config.kind === "error" ? { tone: "bad" as const, text: "mất kết nối" }
    : { tone: "pending" as const, text: "đang kết nối" };

  return (
    <section className="stack" aria-label="overview">
      <div className="hero">
        <div className="eyebrow">Mục tiêu đồ án · Topic 14</div>
        <h2>Hệ thống có sẵn lỗi → tấn công → đổi parameter → cùng tấn công phải thất bại</h2>
        <p>Mỗi profile là một file parameter. Tấn công giữ nguyên ở cả hai lần; khác biệt duy nhất là parameter của target — nên kết quả trước/sau chính là bằng chứng lỗi nằm ở đâu và đã bị chặn thế nào.</p>
        <div className="loop" data-testid="overview-loop">
          <div className="loop-step">
            <span className="loop-num">1</span>
            <b>Lỗi đang bật</b>
            <span>mỗi track một profile (<code style={{ background: "rgba(255,255,255,.18)" }}>D_missing_validation</code>, <code style={{ background: "rgba(255,255,255,.18)" }}>E_nonce_bias</code>, <code style={{ background: "rgba(255,255,255,.18)" }}>F_vulnerable_build</code>, <code style={{ background: "rgba(255,255,255,.18)" }}>G_weak_policy</code>) tắt đúng một control: SEC-C01, SEC-N01, SEC-F01, SEC-V01</span>
          </div>
          <div className="loop-step">
            <span className="loop-num">2</span>
            <b>Tấn công bản lỗi</b>
            {lab.kind === "ready"
              ? <><span className="loop-kpi">{through} run xuyên qua</span><span>hồi khóa (D, E), đo được timing (F), chữ ký không hợp lệ vẫn được nhận (G)</span></>
              : <span>{lab.kind === "empty" ? "Chưa có bằng chứng — chạy make cycle" : lab.kind === "error" ? "Không tải được bundle" : "Đang tải bằng chứng…"}</span>}
          </div>
          <div className="loop-step">
            <span className="loop-num">3</span>
            <b>Đổi parameter</b>
            <span><code style={{ background: "rgba(255,255,255,.18)" }}>&lt;track&gt;.yaml → fixed.yaml</code>. Không sửa tấn công, không đổi corpus, seed hay ngân sách.</span>
          </div>
          <div className="loop-step">
            <span className="loop-num">4</span>
            <b>Tấn công lại thất bại</b>
            {lab.kind === "ready"
              ? <><span className="loop-kpi">{verified} / {cycles.length} vòng lặp đã xác minh</span><span>{blocked} run bản vá chặn được cùng tấn công</span></>
              : <span>Verdict <code style={{ background: "rgba(255,255,255,.18)" }}>fixed_verified</code> sẽ hiện ở đây khi có bằng chứng.</span>}
          </div>
        </div>
        <div className="track-chips" data-testid="overview-track-chips">
          {LOOP_TRACKS.map((t) => {
            const c = lab.kind === "ready" ? latestCycle(lab.data.runs, t) : undefined;
            return (
              <span key={t} className={`track-chip${c?.outcome === "fixed_verified" ? " ok" : ""}`} data-testid={`overview-verdict-${t}`}>
                <span className="letter">{t}</span>
                {c ? <span className="mono">{c.outcome}</span> : <span>chưa có vòng lặp</span>}
              </span>
            );
          })}
        </div>
      </div>

      <div className="kpi" data-testid="overview-status">
        <div className="kpi-tile">
          <div className="kpi-label"><Dot tone={backend.tone} /> Backend API</div>
          <div className="kpi-value" style={{ fontSize: "1.15rem" }}>{backend.text}</div>
          <div className="kpi-sub mono">{BACKEND_URL}</div>
        </div>
        <div className="kpi-tile ok">
          <div className="kpi-label"><Dot tone="ok" /> Chain lab</div>
          <div className="kpi-value" style={{ fontSize: "1.15rem" }} data-testid="overview-chain">{labChain.id}</div>
          <div className="kpi-sub">{labChain.name} · token lab không có giá trị thật</div>
        </div>
        <div className="kpi-tile">
          <div className="kpi-label"><Dot tone={config.kind === "ready" ? "ok" : "pending"} /> Profile đang phục vụ</div>
          <div className="kpi-value" style={{ fontSize: "1.15rem" }} data-testid="overview-profile">
            {config.kind === "ready" ? <span className={`profile-${config.config.profile}`}>{config.config.profile}</span> : "—"}
          </div>
          <div className="kpi-sub">do operator cấu hình khi dựng backend; người dùng không có nút đổi sang bản lỗi</div>
        </div>
        <div className="kpi-tile">
          <div className="kpi-label"><Dot tone={lab.kind === "ready" ? "ok" : "pending"} /> Bằng chứng lab</div>
          <div className="kpi-value" style={{ fontSize: "1.15rem" }}>{lab.kind === "ready" ? `${lab.data.runs.length} run` : lab.kind === "empty" ? "chưa có bundle" : lab.kind === "error" ? "lỗi tải" : "…"}</div>
          <div className="kpi-sub">{lab.kind === "ready" ? `${lab.data.figures.length} chart · make dashboard để cập nhật` : "make dashboard → apps/dapp/public/lab/"}</div>
        </div>
      </div>

      {config.kind === "error" && (
        <div className="banner" role="alert">
          <Icon name="alert" size={18} />
          <div>
            <b>Chưa kết nối được backend.</b>
            <div className="small">Chạy backend ở <code className="mono">{BACKEND_URL}</code> (xem <code className="mono">scripts/backend/smoke.sh</code>), rồi thử lại.</div>
          </div>
          <button type="button" className="btn" onClick={onRetry}>Thử lại</button>
        </div>
      )}

      <div className="grid two">
        <Card title="Một lệnh swap đi qua đâu" description="Ví chỉ ký; gas do relayer trả; hợp đồng tự kiểm tra trước khi thực hiện.">
          <div className="flow" aria-label="luồng lệnh">
            <div className="flow-node"><b>1 · Ví</b><small>Ký EIP-712 (SwapOrder, 8 trường). Khóa không rời ví.</small></div>
            <span className="flow-arrow" aria-hidden="true">→</span>
            <div className="flow-node hi"><b>2 · DApp</b><small>Mã hóa thành envelope JWE: ECDH-ES + A256GCM, receiver P-256.</small></div>
            <span className="flow-arrow" aria-hidden="true">→</span>
            <div className="flow-node hi"><b>3 · Backend API</b><small>Giải mã, kiểm orderHash; idempotent — gửi lại không tạo lệnh mới.</small></div>
            <span className="flow-arrow" aria-hidden="true">→</span>
            <div className="flow-node"><b>4 · Relayer</b><small>Gửi tx và trả gas; một relayer giữ lock toàn DB.</small></div>
            <span className="flow-arrow" aria-hidden="true">→</span>
            <div className="flow-node"><b>5 · Router</b><small>Tự kiểm signer, domain, nonce, deadline, minOut; revert nguyên tử.</small></div>
          </div>
          <p className="muted small" style={{ marginTop: ".6rem" }}>Indexer dựng lại trạng thái lệnh từ event/receipt, có checkpoint và dedupe — không tin trạng thái trong bộ nhớ.</p>
        </Card>

        <Card title="Lỗi ECC nằm ở đâu" description="Bốn điểm gắn lỗi, mỗi điểm một parameter. Bảng bên phải là giá trị ở hai profile.">
          <div className="table-wrap">
            <table className="table cards" role="table">
              <caption className="visually-hidden">Bốn điểm gắn lỗi: tham số, control bị tắt, giá trị ở bản lỗi và giá trị ở bản vá.</caption>
              <thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Track</th><th scope="col" role="columnheader">Lỗi</th><th scope="col" role="columnheader">Control</th><th scope="col" role="columnheader">Lỗi</th><th scope="col" role="columnheader">Vá</th></tr></thead>
              <tbody role="rowgroup">
                {LOOP_TRACKS.map((t) => {
                  const i = TRACKS[t];
                  return (
                    <tr key={t} role="row" data-testid={`overview-fault-${t}`}>
                      <td role="cell" data-label="Track"><Badge tone="accent">Track {t}</Badge></td>
                      <td role="cell" data-label="Lỗi">
                        <span className="mono">{i.parameter}</span>
                        <div className="muted small">{i.title}</div>
                      </td>
                      <td role="cell" data-label="Control" className="mono">{i.control}</td>
                      <td role="cell" data-label="Lỗi"><Badge tone="bad" className="mono">{i.vulnerable}</Badge></td>
                      <td role="cell" data-label="Vá"><Badge tone="ok" className="mono">{i.fixed}</Badge></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <DemoCard state={demo} onOpen={onOpenDemo} />

      <div className="grid two">
        <Card title="Hướng dẫn 5 phút">
          <ol className="steps-list">
            <li><div><b>Kết nối ví</b><p>Ví mock là tài khoản anvil #1, chain {labChain.id}. Ví ở mạng khác sẽ bị chặn ký.</p></div></li>
            <li><div><b>Nhận token lab</b><p>Faucet mint một lượng cố định LBA và LBB — chỉ có giá trị trên chain lab.</p></div></li>
            <li><div><b>Quote → Xem lại → Approve → Ký</b><p>Quote lấy theo block hiện tại; approve đúng lượng cho Router; chữ ký EIP-712 cho phép Router chuyển đúng lượng đó. Trang Giao dịch có bố cục exchange: khối lệnh · chart pool · giao dịch gần nhất · lịch sử lệnh.</p></div></li>
            <li><div><b>Theo dõi lệnh</b><p>received → validated → submitted → confirmed. “Đã nhận lệnh” (202) chưa phải swap thành công. Xem log Swap/Mint/Burn và “Giao dịch gần nhất” ở <b>Thị trường</b>/<b>Giao dịch</b>, thêm/rút LP ở <b>Thanh khoản</b>.</p></div></li>
            <li><div><b>Xem bằng chứng trước/sau</b><p>Tab Kết quả lab: cùng tấn công ở bản lỗi và bản vá của từng track.</p></div></li>
          </ol>
          <div className="row" style={{ marginTop: ".9rem" }}>
            <button type="button" className="btn btn-primary" onClick={() => onNavigate("swap")}><Icon name="swap" size={16} /> Mở trang Giao dịch</button>
            <button type="button" className="btn" onClick={() => onNavigate("market")}><Icon name="layers" size={16} /> Thị trường</button>
            <button type="button" className="btn" onClick={() => onNavigate("lab")}><Icon name="flask" size={16} /> Xem bằng chứng lab</button>
          </div>
        </Card>
        <Card title="Người vận hành chạy vòng lặp thế nào" description="Các lệnh này ở terminal, không có trong UI. Tấn công không bao giờ đọc file parameter.">
          <ol className="steps-list">
            <li><div><b>Xem lỗi đang bật</b><p><code>cat deploy/profiles/D_missing_validation.yaml</code></p></div></li>
            <li><div><b>Tấn công bản lỗi</b><p><code>make run-track TRACK=D PROFILE=D_missing_validation</code></p></div></li>
            <li><div><b>Chạy cả vòng, cùng tấn công</b><p><code>make cycle TRACK=D</code> — E, F, G tương tự. Verdict <code>fixed_verified</code> = đạt.</p></div></li>
            <li><div><b>Đưa bằng chứng vào DApp</b><p><code>make dashboard</code> rồi build lại DApp.</p></div></li>
            <li><div><b>Kiểm thử lại toàn bộ</b><p><code>make test-all</code> và <code>make test-slow</code>.</p></div></li>
          </ol>
          <p className="muted small" style={{ marginTop: ".75rem" }}><Icon name="shield" size={14} /> Mọi token, khóa, giao dịch chỉ tồn tại trên anvil cục bộ. Không sử dụng với tài sản thật.</p>
        </Card>
      </div>
    </section>
  );
}
