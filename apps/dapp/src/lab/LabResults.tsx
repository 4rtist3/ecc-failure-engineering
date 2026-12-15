import { useEffect, useMemo, useState } from "react";
import { LAB_RUNS_URL } from "../chain.js";
import {
  TRACK_ORDER, disabledControls, fetchLabRuns, newestFirst, outcomeLabel, outcomeTone, trackCounts,
  type LabRun,
} from "../lib/labRuns.js";
import { Badge, Card, Dot, Empty, Icon, Segmented, Skeleton, when } from "../ui.js";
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

/** Read-only lab dashboard (Proposal 7.4): the runs the OPERATOR created, track by track, before and after the
 *  parameter change. No button starts a run and no control switches a fault — evidence is read from the bundle. */
export function LabResults({ url = LAB_RUNS_URL }: LabResultsProps) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [track, setTrack] = useState("all");
  const [chosenProfile, setChosenProfile] = useState("all");
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    fetchLabRuns(url, ctrl.signal)
      .then((b) => setState(b.runs.length ? { kind: "ready", runs: b.runs, figures: b.figures, generatedAt: b.generated_at } : { kind: "empty" }))
      .catch((e: Error) => {
        if (ctrl.signal.aborted) return;
        setState(/HTTP 404/.test(e.message) ? { kind: "empty" } : { kind: "error", message: e.message });
      });
    return () => ctrl.abort();
  }, [url]);

  const ready = state.kind === "ready" ? state : null;
  const tracks = useMemo(() => (ready ? tracksOf(ready.runs) : []), [ready]);
  const profiles = useMemo(() => (ready ? ["all", ...new Set(ready.runs.map((r) => r.profile))] : ["all"]), [ready]);

  const rows = useMemo(() => {
    if (!ready) return [];
    const q = query.trim().toLowerCase();
    return newestFirst(ready.runs).filter((r) =>
      (track === "all" || r.track === track) && (chosenProfile === "all" || r.profile === chosenProfile) &&
      (!q || r.run_id.toLowerCase().includes(q) || (disabledControls(r) ?? "").toLowerCase().includes(q) || r.outcome.toLowerCase().includes(q)));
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

  const figureBase = url.slice(0, url.lastIndexOf("/") + 1);
  return (
    <section className="stack" aria-label="lab-results">
      <Card
        title="Bảng kết quả lab (chỉ đọc)"
        description="Run do người vận hành tạo ở từng track D–G, trước và sau vá. Một run chỉ bật một lỗi; manifest ghi control đã tắt. Không có nút chạy hay đổi profile ở đây."
        actions={ready && <><Dot tone={track === "all" && chosenProfile === "all" ? "ok" : "pending"} /><span className="small muted">{rows.length} / {ready.runs.length} run{ready.generatedAt ? ` · sinh ${when(ready.generatedAt)}` : ""}</span></>}
      />

      {state.kind === "loading" && (
        <Card><div className="stack" style={{ gap: ".6rem" }}><Skeleton w="40%" /><Skeleton /><Skeleton w="70%" /></div></Card>
      )}
      {state.kind === "empty" && (
        <Card testid="lab-empty">
          <Empty icon="flask" title="Chưa có bundle bằng chứng trong DApp">
            <p>Operator chạy: <code className="mono">make dashboard</code> để sinh <code className="mono">apps/dapp/public/lab/lab-runs.json</code> từ <code className="mono">runs/</code>, rồi build lại DApp.</p>
          </Empty>
        </Card>
      )}
      {state.kind === "error" && (
        <Card><p className="alert" role="alert" data-testid="lab-error">Không tải được lab-runs.json: {state.message}</p></Card>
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
                  <div className="pair" data-testid={`lab-pair-${t}`}>
                    <div className="pair-side">
                      <small>{FAULT_PROFILE_BY_TRACK[t] ?? "bản lỗi"}</small>
                      {vuln
                        ? <Badge tone={outcomeTone(vuln.outcome, vuln.attack_succeeded)} className="mono">{vuln.outcome}</Badge>
                        : <span className="muted-side">chưa có run</span>}
                    </div>
                    <span className="pair-arrow" aria-hidden="true">→</span>
                    <div className="pair-side">
                      <small>fixed</small>
                      {fix
                        ? <Badge tone={outcomeTone(fix.outcome, fix.attack_succeeded)} className="mono">{fix.outcome}</Badge>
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
                </Card>
              );
            })}
          </div>

          <Card
            title="Toàn bộ run"
            description="Mới nhất trước. Bấm một dòng để xem manifest: đường cong, build, nguồn dữ liệu."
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
              <table className="table">
                <thead>
                  <tr><th>run_id</th><th>track</th><th>profile</th><th>trạng thái</th><th>outcome</th><th>tấn công</th><th className="num">mẫu</th><th>control đã tắt</th></tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const expanded = open === r.run_id;
                    return (
                      <RowGroup key={r.run_id} r={r} expanded={expanded} onToggle={() => setOpen(expanded ? null : r.run_id)} />
                    );
                  })}
                </tbody>
              </table>
              {rows.length === 0 && <div style={{ padding: "1rem 0" }}><Empty icon="search" title="Không run nào khớp bộ lọc" /></div>}
            </div>
            <p className="muted small">Nguồn: <code className="mono">runs/**/manifest.json</code> · sinh lúc {ready.generatedAt ? when(ready.generatedAt) : "—"} · {ready.runs.length} run, kể cả thất bại/timeout.</p>
          </Card>

          {ready.figures.length > 0 && (
            <Card title="Chart" description="Sinh từ artifact thật (matplotlib), không sửa tay.">
              <div className="figure-grid">
                {ready.figures.map((f) => (
                  <figure key={f}>
                    <img src={`${figureBase}figures/${f}`} alt={f} loading="lazy" />
                    <figcaption>{FIGURE_CAPTIONS[f] ?? "Chart từ artifact"}<span className="mono">{f}</span></figcaption>
                  </figure>
                ))}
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
    ["created_at", when(r.created_at)], ["curve", r.curve], ["build", r.build], ["source_type", r.source_type],
    ["controls (manifest)", r.controls?.disabled?.length ? r.controls.disabled.join(", ") : r.controls ? "[]" : "—"],
  ];
  return (
    <>
      <tr className={`clickable${expanded ? " expanded" : ""}`} data-testid="lab-row" onClick={onToggle} aria-expanded={expanded}>
        <td className={`mono runid${expanded ? " expanded" : ""}`}>{r.run_id}</td>
        <td><Badge tone="accent">Track {r.track}</Badge></td>
        <td><Badge tone={profileTone(r.profile)}>{r.profile}</Badge></td>
        <td><Badge tone={r.status === "completed" ? "ok" : "bad"}>{r.status}</Badge></td>
        <td>{outcomeLabel(r.outcome)} <span className="mono muted">({r.outcome})</span></td>
        <td><Badge tone={outcomeTone(r.outcome, r.attack_succeeded)}>{attack}</Badge></td>
        <td className="mono num">{r.sample_count ?? "—"}</td>
        <td className="mono" data-testid="lab-disabled">{disabledControls(r) ?? "—"}</td>
      </tr>
      {expanded && (
        <tr className="detail" data-testid="lab-row-detail">
          <td colSpan={9}>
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
