import { useEffect, useRef, useState } from "react";
import { Card, Icon, type IconName } from "../ui.js";
import type { View } from "../overview/Overview.js";
import { DEMO_STEPS, currentStep, doneCount, isDone, type DemoState, type DemoStep } from "./demoScenario.js";

export interface DemoGuideProps {
  state: DemoState;
  open: boolean;
  onClose: () => void;
  onNavigate: (view: View) => void;
  onMarkDone: (id: string) => void;
  onRestart: () => void;
}

const ICON: IconName = "play";

/** Everything Tab can land on inside the drawer: the trap keeps the keyboard in the dialog. */
const FOCUSABLE = "a[href], button:not(:disabled), input, select, textarea, [tabindex]:not([tabindex='-1'])";

/** The topbar entry point: one button with the live progress "n/m". */
export function DemoGuideButton({ state, onOpen, open = false }: { state: DemoState; onOpen: () => void; open?: boolean }) {
  const done = doneCount(state);
  const total = DEMO_STEPS.length;
  return (
    <button type="button" className={`btn btn-sm${done === total ? " demo-done" : ""}`} onClick={onOpen}
            aria-haspopup="dialog" aria-expanded={open} aria-controls="demo-drawer" data-testid="demo-open" title="Kịch bản demo có sẵn: làm gì, nói gì, xem ở đâu">
      <Icon name={ICON} size={14} /> Demo <span className="mono" data-testid="demo-progress">{done}/{total}</span>
    </button>
  );
}

/** Side drawer with the scripted steps. It only navigates and explains; a step is "done" when the session
 *  observed it, and "presented" when the presenter says they already showed it. */
export function DemoGuide({ state, open, onClose, onNavigate, onMarkDone, onRestart }: DemoGuideProps) {
  const [active, setActive] = useState(0);
  const rootRef = useRef<HTMLDivElement>(null);
  const navigating = useRef(false);
  const done = doneCount(state);
  const total = DEMO_STEPS.length;

  useEffect(() => {
    if (!open) return;
    const { index } = currentStep(state); // first step that is neither observed nor presented
    setActive(index === -1 ? DEMO_STEPS.length - 1 : index);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps -- only when the drawer opens

  // A modal dialog owns the keyboard: focus moves into it, Tab cycles inside it, Escape closes it, and closing
  // hands the focus back to whatever opened it — unless the drawer navigated away, then the page does.
  useEffect(() => {
    if (!open) return;
    navigating.current = false;
    const root = rootRef.current;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const focusables = () => Array.from(root?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? []);
    focusables()[0]?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { onClose(); return; }
      if (e.key !== "Tab") return;
      const list = focusables();
      if (list.length === 0) return;
      const first = list[0];
      const last = list[list.length - 1];
      const active = document.activeElement;
      if (e.shiftKey && (active === first || !root?.contains(active))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active === last || !root?.contains(active))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      if (!navigating.current && previous?.isConnected) previous.focus();
    };
  }, [open, onClose]);

  if (!open) return null;
  const step = DEMO_STEPS[active];
  const stateOf = (s: DemoStep): "done" | "presented" | "todo" =>
    s.done(state) ? "done" : state.presented.includes(s.id) ? "presented" : "todo";
  const next = DEMO_STEPS.slice(active + 1).find((s) => !isDone(state, s)) ?? null;

  return (
    <div className="drawer-root" id="demo-drawer" ref={rootRef} role="dialog" aria-modal="true" aria-label="Kịch bản demo" data-testid="demo-drawer">
      <div className="drawer-overlay" onClick={onClose} />
      <aside className="drawer">
        <header className="drawer-head">
          <div>
            <div className="eyebrow">Kịch bản demo · 15–20 phút</div>
            <h2>Kịch bản demo <span className="mono" data-testid="demo-progress-drawer">{done}/{total}</span></h2>
            <p className="muted small">Mỗi bước tự đánh dấu xong khi phiên làm việc thật sự đạt được nó; “Đánh dấu đã trình bày” chỉ ghi nhận người trình bày đã nói tới bước đó, không thay thế bằng chứng.</p>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Đóng kịch bản"><Icon name="x" size={16} /></button>
        </header>

        <div className="guide-progress" aria-hidden="true">
          {DEMO_STEPS.map((s, i) => (
            <span key={s.id} className={`guide-seg ${stateOf(s) === "done" ? "done" : stateOf(s) === "presented" ? "presented" : ""} ${i === active ? "active" : ""}`} />
          ))}
        </div>

        <ol className="guide-list">
          {DEMO_STEPS.map((s, i) => (
            <li key={s.id}>
              <button type="button" className={`guide-step ${i === active ? "active" : ""}`} data-state={stateOf(s)}
                      aria-current={i === active ? "step" : undefined} onClick={() => setActive(i)} data-testid={`demo-step-${s.id}`}>
                <span className="guide-num">{stateOf(s) === "todo" ? i + 1 : "✓"}</span>
                <span className="guide-text"><b>{s.title}</b><small>{s.line}</small></span>
              </button>
            </li>
          ))}
        </ol>

        {step && (
          <section className="guide-detail" aria-label="bước đang chọn">
            <div className="guide-actions">
              <span className="badge badge-accent">Bước {active + 1}</span>
              <span className="muted small">Trang: {VIEWS[step.view]}</span>
            </div>
            <p className="narrator" data-testid="demo-narrator">“{step.narrator}”</p>
            <p className="small"><b>Làm gì:</b> {step.line}</p>
            <p className="muted small"><b>Nhìn ở đâu:</b> {step.hint}</p>
            <div className="row" style={{ marginTop: ".7rem" }}>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => { navigating.current = true; onNavigate(step.view); onClose(); }}>
                <Icon name="arrow" size={14} /> Đến trang
              </button>
              {!isDone(state, step) && (
                <button type="button" className="btn btn-sm" onClick={() => onMarkDone(step.id)}>Đánh dấu đã trình bày</button>
              )}
              {next && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => setActive(DEMO_STEPS.indexOf(next))}>
                  Bước tiếp theo <Icon name="arrow" size={14} />
                </button>
              )}
            </div>
          </section>
        )}

        <footer className="drawer-foot">
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRestart} disabled={done === 0}><Icon name="refresh" size={14} /> Bắt đầu lại</button>
          <span className="muted small">{done === total ? "Hoàn thành kịch bản." : "Kịch bản chỉ điều hướng và gợi ý lời dẫn; mọi thao tác vẫn do người trình bày thực hiện."}</span>
        </footer>
      </aside>
    </div>
  );
}

const VIEWS: Record<View, string> = {
  overview: "Console › Tổng quan", market: "Sàn › Thị trường", swap: "Sàn › Swap", liquidity: "Sàn › Pool", history: "Sàn › Lịch sử", lab: "Console › Kết quả kiểm thử",
};

/** Small inline card for the overview: "the script exists, open it". The count and the list come from DEMO_STEPS. */
export function DemoCard({ state, onOpen }: { state: DemoState; onOpen: () => void }) {
  const done = doneCount(state);
  return (
    <Card label="demo-card" title={<><Icon name="play" size={16} /> Kịch bản demo có sẵn</>}
          description={`${DEMO_STEPS.length} bước: ${DEMO_STEPS.map((s) => s.title).join(" → ")}. Mỗi bước có lời dẫn và trang cần mở.`}>
      <div className="demo-strip" aria-hidden="true">
        {DEMO_STEPS.map((s) => <span key={s.id} className={`guide-seg ${s.done(state) ? "done" : state.presented.includes(s.id) ? "presented" : ""}`} title={s.title} />)}
      </div>
      <div className="row" style={{ marginBottom: 0 }}>
        <button type="button" className="btn btn-primary" onClick={onOpen}><Icon name="play" size={16} /> Mở kịch bản</button>
        <span className="muted small">{done}/{DEMO_STEPS.length} bước đã xong trong phiên này</span>
      </div>
    </Card>
  );
}
