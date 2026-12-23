import { useEffect, useMemo, useState } from "react";
import { LAB_RUNS_URL } from "../chain.js";
import {
  TRACK_ORDER, disabledControls, fetchLabRuns, newestFirst, outcomeLabel, outcomeTone, trackCounts,
  type LabRun,
} from "../lib/labRuns.js";
import { Badge, Card, Dot, Empty, Icon, Segmented, Skeleton, Spinner, when } from "../ui.js";
import { FIGURE_CAPTIONS, TRACKS, TRACK_TITLES } from "./trackInfo.js";
import { FAULT_PROFILE_BY_TRACK, isFaultProfile } from "../lib/config.js";

export interface LabResultsProps { url?: string }

type State =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "ready"; runs: LabRun[]; figures: string[]; generatedAt: string }
  | { kind: "error"; message: string };

type Tone = "ok" | "pending" | "bad" | "neutral" | "accent";

/** Profile → colour: the faulty build reads as a warning, the patched one as safe. */
function profileTone(p: string): Tone {
  if (isFaultProfile(p)) return "bad";
  if (p === "fixed") return "ok";
  if (p === "cycle") return "accent";
  return "neutral";
}

/** The most recent run of one track on one profile (newest first, verdict row first on a tie). */
function latest(runs: LabRun[], track: string, profile: string): LabRun | undefined {
  return newestFirst(runs.filter((r) => r.track === track && r.profile === profile))[0];
}

function verdictTone(outcome: string): Tone {
  if (outcome === "fixed_verified") return "ok";
  if (outcome === "not_fixed") return "bad";
  return "pending";
}

/** Tracks that have at least one run, in the project's A–H order. */
function tracksOf(runs: LabRun[]): string[] {
  const seen = new Set(runs.map((r) => r.track));
  return [...seen].sort((a, b) => (TRACK_ORDER.indexOf(a) + 100) % 100 - (TRACK_ORDER.indexOf(b) + 100) % 100 || a.localeCompare(b));
}

/** How one side of a before/after pair answered the SAME attack. */
function attackWord(r: LabRun): string {
  return r.attack_succeeded === true ? "xuyên qua" : r.attack_succeeded === false ? "chặn lại" : "—";
}

/** One sentence for the cycle verdict row, so the badge is not the only thing a reader gets. */
function verdictNote(cycle: LabRun): string {
  if (cycle.outcome === "fixed_verified") return "Cùng một tấn công: xuyên qua ở bản lỗi, chặn lại ở bản vá.";
  if (cycle.outcome === "not_fixed") return "Đổi parameter rồi mà tấn công vẫn xuyên qua — parameter chưa đủ.";
  if (cycle.outcome === "attack_never_worked") return "Tấn công không xuyên qua ngay ở bản lỗi, nên chưa có bằng chứng về lỗi.";
  return `Verdict của vòng lặp: ${cycle.outcome}.`;
}

/** The facts of one side of a track pair, all read from that run's manifest. */
function PairFacts({ run, param }: { run: LabRun; param?: string }) {
  return (
    <ul className="pair-facts">
      <li><span>Tham số</span><b className="mono">{param ?? "—"}</b></li>
      <li><span>Control tắt</span><b className="mono">{disabledControls(run) ?? "—"}</b></li>
      <li><span>Tấn công</span><b>{attackWord(run)}</b></li>
      <li><span>Số mẫu</span><b className="mono">{run.sample_count ?? "—"}</b></li>
      <li><span>Lúc</span><b>{when(run.created_at)}</b></li>
    </ul>
  );
}

/** Read-only lab dashboard (Proposal 7.4): the runs the OPERATOR created, track by track, before and after the
 *  parameter change. No button starts a run and no control switches a fault — evidence is read from the bundle. */
export function LabResults({ url = LAB_RUNS_URL }: LabResultsProps) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [track, setTrack] = useState("all");
  const [chosenProfile, setChosenProfile] = useState("all");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    setState({ kind: "loading" });
    fetchLabRuns(url, ctrl.signal)
      .then((b) => setState(b.runs.length ? { kind: "ready", runs: b.runs, figures: b.figures, generatedAt: b.generated_at } : { kind: "empty" }))
      .catch((e: Error) => {
        if (ctrl.signal.aborted) return;
        setState(/HTTP 404/.test(e.message) ? { kind: "empty" } : { kind: "error", message: e.message });
      });
    return () => ctrl.abort();
  }, [url, attempt]);

  const ready = state.kind === "ready" ? state : null;
  const tracks = useMemo(() => (ready ? tracksOf(ready.runs) : []), [ready]);
  const profiles = useMemo(() => (ready ? ["all", ...new Set(ready.runs.map((r) => r.profile))] : ["all"]), [ready]);

  const rows = useMemo(() => {
    if (!ready) return [];
    const q = query.trim().toLowerCase();
    // 14B-57: the bundle only guarantees run_id/track/status (see lib/labRuns.ts). A run whose outcome or profile
    // is missing must neither crash the search box (it used to blank the whole Lab view) nor be dropped from the
    // table — it simply does not match a query.
    const lower = (v: unknown) => (typeof v === "string" ? v.toLowerCase() : "");
    return newestFirst(ready.runs).filter((r) =>
      (track === "all" || r.track === track) && (chosenProfile === "all" || r.profile === chosenProfile) &&
      (!q || lower(r.run_id).includes(q) || lower(disabledControls(r)).includes(q) || lower(r.outcome).includes(q)));
  }, [ready, track, chosenProfile, query]);

  const summary = useMemo(() => {
    if (!ready) return null;
    const cycles = ready.runs.filter((r) => r.profile === "cycle");
    const count = (o: string) => cycles.filter((r) => r.outcome === o).length;
    return {
      cycles: cycles.length,
      verified: count("fixed_verified"),
      notFixed: count("not_fixed"),
      never: count("attack_never_worked"),
      broken: ready.runs.filter((r) => r.status !== "completed").length,
    };
  }, [ready]);

  const filtered = track !== "all" || chosenProfile !== "all" || query.trim() !== "";
  const resetFilters = () => { setTrack("all"); setChosenProfile("all"); setQuery(""); };
  const figureBase = url.slice(0, url.lastIndexOf("/") + 1);
  return (
    <section className="stack" aria-label="lab-results">
      <h2 className="visually-hidden">Bảng kết quả kiểm thử (chỉ đọc)</h2>
      {ready && (
        <div className="page-meta">
          <span className="small muted" role="status" aria-live="polite">
            <Dot tone={filtered ? "pending" : "ok"} /> {rows.length} trên {ready.runs.length} run{ready.generatedAt ? `, sinh lúc ${when(ready.generatedAt)}` : ""}
          </span>
          <span className="small muted">Run do người vận hành tạo ở từng track D–G. Không có nút chạy hay đổi cấu hình ở đây.</span>
        </div>
      )}

      {state.kind === "loading" && (
        <Card>
          <div className="stack" style={{ gap: ".6rem" }}>
            <Spinner label="Đang tải bằng chứng lab" />
            <Skeleton w="40%" /><Skeleton /><Skeleton w="70%" />
          </div>
        </Card>
      )}
      {state.kind === "empty" && (
        <Card testid="lab-empty">
          <Empty icon="flask" title="Chưa có bundle bằng chứng trong DApp">
            <p>Operator chạy: <code className="mono">make dashboard</code> để sinh <code className="mono">apps/dapp/public/lab/lab-runs.json</code> từ <code className="mono">runs/</code>, rồi build lại DApp.</p>
          </Empty>
        </Card>
      )}
      {state.kind === "error" && (
        <Card>
          <p className="alert" role="alert" data-testid="lab-error">Không tải được lab-runs.json: {state.message}</p>
          <p className="muted small">File này do <code className="mono">make dashboard</code> sinh ra và được phục vụ cùng DApp. Nếu nó chắc chắn có ở <code className="mono">{url}</code> thì lỗi nằm ở mạng hoặc ở bản build.</p>
          <button type="button" className="btn" onClick={() => setAttempt((n) => n + 1)}><Icon name="refresh" size={14} /> Tải lại</button>
        </Card>
      )}

      {ready && summary && (
        <>
          <div className="kpi" data-testid="lab-kpi">
            <div className="kpi-tile ok">
              <div className="kpi-label">Vòng lặp đã xác minh vá</div>
              <div className="kpi-value" data-testid="lab-kpi-verified">{summary.verified}<span className="muted" style={{ fontSize: "1rem" }}> / {summary.cycles}</span></div>
              <div className="kpi-sub">tấn công xuyên qua bản lỗi, bị chặn lại ở bản vá</div>
            </div>
            <div className="kpi-tile bad">
              <div className="kpi-label">Đổi parameter vẫn xuyên qua</div>
              <div className="kpi-value" data-testid="lab-kpi-not-fixed">{summary.notFixed}</div>
              <div className="kpi-sub">verdict <code>not_fixed</code> — parameter chưa đủ</div>
            </div>
            <div className="kpi-tile pending">
              <div className="kpi-label">Không ăn ngay từ bản lỗi</div>
              <div className="kpi-value" data-testid="lab-kpi-never">{summary.never}</div>
              <div className="kpi-sub">verdict <code>attack_never_worked</code> — chưa có bằng chứng về lỗi</div>
            </div>
            <div className="kpi-tile">
              <div className="kpi-label">Run lỗi / timeout</div>
              <div className="kpi-value" data-testid="lab-kpi-broken">{summary.broken}</div>
              <div className="kpi-sub">giữ nguyên trong bằng chứng, không bị lọc bỏ</div>
            </div>
          </div>

          <div className="stats" data-testid="lab-track-counts">
            {trackCounts(ready.runs).map((t) => (
              <div className="stat" key={t.track} data-testid={`lab-track-${t.track}`}>
                <span className="stat-label">{TRACK_TITLES[t.track] ?? TRACKS[t.track]?.title ?? `Track ${t.track}`}</span>
                <span className="stat-value">{t.total} run{t.bad ? ` · ${t.bad} lỗi/timeout` : ""}</span>
              </div>
            ))}
          </div>

          <div className="track-grid">
            {tracks.map((t) => {
              const info = TRACKS[t];
              const vuln = latest(ready.runs, t, FAULT_PROFILE_BY_TRACK[t] ?? "");
              const fix = latest(ready.runs, t, "fixed");
              const cycle = latest(ready.runs, t, "cycle");
              return (
                <Card key={t} className="track-card" testid={`lab-track-card-${t}`}>
                  <div className="track-top">
                    <span className={`track-letter t-${t}`} aria-hidden="true">{t}</span>
                    <div>
                      <b>{TRACK_TITLES[t] ?? info?.title ?? `Track ${t}`}</b>
                      <span className="muted small">{info?.target ?? "Run baseline / runner tổng quát"}</span>
                    </div>
                  </div>
                  {info && (
                    <div className="track-param">
                      <span>Control <code>{info.control}</code></span>
                      <span><code>{info.parameter}</code></span>
                    </div>
                  )}
                  {/* Before / after: the same attack, the same corpus and seed — only the parameter differs. */}
                  <div className="pair" data-testid={`lab-pair-${t}`}>
                    <div className="pair-side">
                      <small>{FAULT_PROFILE_BY_TRACK[t] ?? "bản lỗi"}</small>
                      {vuln
                        ? <><Badge tone={outcomeTone(vuln.outcome, vuln.attack_succeeded)} className="mono">{vuln.outcome}</Badge><PairFacts run={vuln} param={info?.vulnerable} /></>
                        : <span className="muted-side">chưa có run</span>}
                    </div>
                    <span className="pair-arrow" aria-hidden="true">→</span>
                    <div className="pair-side">
                      <small>fixed</small>
                      {fix
                        ? <><Badge tone={outcomeTone(fix.outcome, fix.attack_succeeded)} className="mono">{fix.outcome}</Badge><PairFacts run={fix} param={info?.fixed} /></>
                        : <span className="muted-side">chưa có run</span>}
                    </div>
                  </div>
                  <div className="row" style={{ margin: 0, justifyContent: "space-between" }}>
                    {cycle
                      ? <Badge tone={verdictTone(cycle.outcome)}><Icon name={cycle.outcome === "fixed_verified" ? "check" : "alert"} size={13} /> <span className="mono">{cycle.outcome}</span></Badge>
                      : <span className="muted small">chưa có vòng lặp</span>}
                    <button type="button" className="btn btn-sm btn-ghost" onClick={() => { setTrack(t); setChosenProfile("all"); setQuery(""); }}>
                      Lọc bảng theo {t}
                    </button>
                  </div>
                  {cycle && <p className="verdict-note">{verdictNote(cycle)}</p>}
                </Card>
              );
            })}
          </div>

          <Card
            title="Toàn bộ run"
            description="Mới nhất trước. Bấm một dòng hay nút Chi tiết để xem manifest: đường cong, build, nguồn dữ liệu."
          >
            <div className="toolbar">
              <div className="group">
                <Segmented label="lọc theo track" value={track} onChange={setTrack}
                           options={[{ value: "all", label: "Mọi track" }, ...tracks.map((t) => ({ value: t, label: `Track ${t}` }))]} />
                <select className="input" style={{ width: "auto" }} aria-label="lọc theo profile" value={chosenProfile} onChange={(e) => setChosenProfile(e.target.value)}>
                  {profiles.map((p) => <option key={p} value={p}>{p === "all" ? "Mọi profile" : p}</option>)}
                </select>
              </div>
              <label className="search">
                <Icon name="search" size={15} />
                <input className="input" aria-label="Tìm kiếm" placeholder="run_id, outcome, control…" value={query} onChange={(e) => setQuery(e.target.value)} />
              </label>
            </div>
            <div className="table-wrap" style={{ marginTop: ".75rem" }}>
              <table className="table cards" role="table">
                <caption className="visually-hidden">Danh sách run của bằng chứng lab, mới nhất trước. Mỗi dòng mở thêm phần chi tiết của run đó.</caption>
                <thead role="rowgroup">
                  <tr role="row"><th scope="col" role="columnheader">run_id</th><th scope="col" role="columnheader">track</th><th scope="col" role="columnheader">profile</th><th scope="col" role="columnheader">trạng thái</th><th scope="col" role="columnheader">outcome</th><th scope="col" role="columnheader">tấn công</th><th scope="col" role="columnheader" className="num">mẫu</th><th scope="col" role="columnheader">control đã tắt</th><th scope="col" role="columnheader"><span className="visually-hidden">chi tiết</span></th></tr>
                </thead>
                <tbody role="rowgroup">
                  {rows.map((r) => {
                    const expanded = open === r.run_id;
                    return (
                      <RowGroup key={r.run_id} r={r} expanded={expanded} onToggle={() => setOpen(expanded ? null : r.run_id)} />
                    );
                  })}
                </tbody>
              </table>
              {rows.length === 0 && (
                <div style={{ padding: "1rem 0" }}>
                  <Empty icon="search" title="Không run nào khớp bộ lọc">
                    <p>Đang lọc theo: track {track === "all" ? "bất kỳ" : track}, profile {chosenProfile === "all" ? "bất kỳ" : chosenProfile}{query.trim() ? `, từ khóa ${query.trim()}` : ""}.</p>
                    <button type="button" className="btn btn-sm" onClick={resetFilters}>Xóa bộ lọc</button>
                  </Empty>
                </div>
              )}
            </div>
            <p className="muted small">Nguồn: <code className="mono">runs/**/manifest.json</code> · sinh lúc {ready.generatedAt ? when(ready.generatedAt) : "—"} · {ready.runs.length} run, kể cả thất bại/timeout.</p>
          </Card>

          {ready.figures.length > 0 && (
            <Card title="Biểu đồ" description="Sinh từ artifact thật (matplotlib), không sửa tay.">
              <div className="figure-grid">
                {ready.figures.map((f) => {
                  const captionId = `lab-figure-${f.replace(/[^A-Za-z0-9_-]/g, "-")}`;
                  return (
                    <figure key={f}>
                      {/* alt stays the artifact name: it identifies the file a reader can look up, and the
                          caption (aria-describedby) carries the meaning. */}
                      <img src={`${figureBase}figures/${f}`} alt={f} aria-describedby={captionId} loading="lazy" />
                      <figcaption id={captionId}>{FIGURE_CAPTIONS[f] ?? "Chart từ artifact"}<span className="mono">{f}</span></figcaption>
                    </figure>
                  );
                })}
              </div>
            </Card>
          )}
        </>
      )}
    </section>
  );
}

function RowGroup({ r, expanded, onToggle }: { r: LabRun; expanded: boolean; onToggle: () => void }) {
  const attack = r.attack_succeeded === true ? "thành công" : r.attack_succeeded === false ? "bị chặn" : "—";
  const facts: [string, string | number | null | undefined][] = [
    ["created_at", when(r.created_at)], ["status", r.status], ["outcome", r.outcome],
    ["attack_succeeded", r.attack_succeeded === null ? "null" : r.attack_succeeded === undefined ? undefined : String(r.attack_succeeded)],
    ["sample_count", r.sample_count ?? undefined],
    ["curve", r.curve], ["build", r.build], ["source_type", r.source_type],
    ["controls (manifest)", r.controls?.disabled?.length ? r.controls.disabled.join(", ") : r.controls ? "[]" : "—"],
    ["disabled_control", r.disabled_control ?? undefined],
  ];
  const detailId = `lab-detail-${r.run_id.replace(/[^A-Za-z0-9_-]/g, "-")}`;
  return (
    <>
      <tr className={`clickable${expanded ? " expanded" : ""}`} role="row" data-testid="lab-row" onClick={onToggle} aria-expanded={expanded}>
        <td role="cell" data-label="run_id" className={`mono runid${expanded ? " expanded" : ""}`}>{r.run_id}</td>
        <td role="cell" data-label="track"><Badge tone="accent">Track {r.track}</Badge></td>
        <td role="cell" data-label="profile"><Badge tone={profileTone(r.profile)}>{r.profile}</Badge></td>
        <td role="cell" data-label="trạng thái"><Badge tone={r.status === "completed" ? "ok" : "bad"}>{r.status}</Badge></td>
        <td role="cell" data-label="outcome">{outcomeLabel(r.outcome)} <span className="mono muted">({r.outcome})</span></td>
        <td role="cell" data-label="tấn công"><Badge tone={outcomeTone(r.outcome, r.attack_succeeded)}>{attack}</Badge></td>
        <td role="cell" data-label="mẫu" className="mono num">{r.sample_count ?? "—"}</td>
        <td role="cell" data-label="control đã tắt" className="mono" data-testid="lab-disabled">{disabledControls(r) ?? "—"}</td>
        <td role="cell" data-label="chi tiết" className="num">
          {/* The keyboard path: a real button, so Enter/Space work and the state is announced. The row itself
              stays clickable for the mouse; stopPropagation keeps one click from toggling twice. */}
          <button type="button" className="btn btn-sm btn-ghost row-toggle" aria-expanded={expanded} aria-controls={detailId}
                  onClick={(e) => { e.stopPropagation(); onToggle(); }}>
            <Icon name="chevronRight" size={13} className="chev" /> Chi tiết
          </button>
        </td>
      </tr>
      {expanded && (
        <tr className="detail" role="row" id={detailId} data-testid="lab-row-detail">
          <td role="cell" colSpan={9}>
            <div className="facts">
              {facts.filter(([, v]) => v !== undefined).map(([k, v]) => (
                <div key={k} className="fact"><span>{k}</span><span className="mono wrap">{v ?? "—"}</span></div>
              ))}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
