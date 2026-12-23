import type { ReactNode, SVGProps } from "react";

/* Small, dependency-free UI primitives shared by every view. No external icon/font package:
 * the DApp must build on a host without network access. */

const PATHS: Record<string, ReactNode> = {
  home: <path d="M3 11.5 12 4l9 7.5M5.5 10v9.5h5v-5.5h3v5.5h5V10" />,
  swap: <path d="M4 8h13l-3-3m6 11H7l3 3" />,
  flask: <path d="M9 3h6M10 3v6l-5.5 9a1.5 1.5 0 0 0 1.3 2.3h12.4a1.5 1.5 0 0 0 1.3-2.3L14 9V3M7.5 15h9" />,
  droplet: <path d="M12 3s6 6.2 6 10.5a6 6 0 0 1-12 0C6 9.2 12 3 12 3Z" />,
  layers: <path d="m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16.5l9 5 9-5" />,
  shield: <path d="M12 3 5 6v5.5c0 4.4 3 7.6 7 9.5 4-1.9 7-5.1 7-9.5V6l-7-3Zm-3 9 2.2 2.2L15.5 10" />,
  zap: <path d="M13 3 5 13.5h6L11 21l8-10.5h-6L13 3Z" />,
  check: <path d="m5 12.5 4.5 4.5L19 7.5" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  alert: <path d="M12 4 3 20h18L12 4Zm0 6v4.5m0 3v.01" />,
  refresh: <path d="M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5" />,
  arrow: <path d="M5 12h14m-5-5 5 5-5 5" />,
  search: <path d="M10.5 4a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13Zm10 16.5-4.6-4.6" />,
  info: <path d="M12 4a8 8 0 1 1 0 16 8 8 0 0 1 0-16Zm0 7v5m0-8v.01" />,
  link: <path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" />,
  lock: <path d="M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6v-9Z" />,
  clock: <path d="M12 4a8 8 0 1 1 0 16 8 8 0 0 1 0-16Zm0 4v4.5l3 2" />,
  file: <path d="M7 3h7l5 5v13H7V3Zm7 0v5h5M10 13h5m-5 3h5" />,
  play: <path d="M8 5v14l11-7L8 5Z" />,
  sun: <path d="M12 7.5a4.5 4.5 0 1 1 0 9 4.5 4.5 0 0 1 0-9ZM12 2.5v2.2M12 19.3v2.2M4.9 4.9l1.6 1.6M17.5 17.5l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.9 19.1l1.6-1.6M17.5 6.5l1.6-1.6" />,
  moon: <path d="M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2Z" />,
  chevron: <path d="m6 9 6 6 6-6" />,
  chevronRight: <path d="m9 6 6 6-6 6" />,
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 18, ...rest }: { name: keyof typeof PATHS; size?: number } & SVGProps<SVGSVGElement>) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.9}
         strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" {...rest}>
      {PATHS[name]}
    </svg>
  );
}

export type Tone = "ok" | "pending" | "bad" | "neutral" | "accent";

export function Badge({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={`badge badge-${tone}${className ? ` ${className}` : ""}`}>{children}</span>;
}

export function Dot({ tone = "pending" }: { tone?: "ok" | "bad" | "pending" }) {
  return <span className={`dot ${tone}`} aria-hidden="true" />;
}

export function Card(props: { title?: ReactNode; description?: ReactNode; actions?: ReactNode; children?: ReactNode; className?: string; label?: string; testid?: string }) {
  const { title, description, actions, children, className, label, testid } = props;
  return (
    <section className={`card${className ? ` ${className}` : ""}`} aria-label={label} data-testid={testid}>
      {(title !== undefined || actions) && (
        <header className="card-head">
          <div>
            {title !== undefined && <h2>{title}</h2>}
            {description !== undefined && <p className="muted">{description}</p>}
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, testid, hint }: { label: string; value: ReactNode; testid?: string; hint?: string }) {
  return (
    <div className="stat">
      <span className="stat-label">{label}</span>
      <span className="stat-value mono" data-testid={testid} title={hint}>{value}</span>
    </div>
  );
}

export function Empty({ icon = "info", title, children }: { icon?: keyof typeof PATHS; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <span className="empty-icon"><Icon name={icon} size={22} /></span>
      <b>{title}</b>
      {children && <div className="small">{children}</div>}
    </div>
  );
}

export function Skeleton({ w = "100%", h = 14 }: { w?: string | number; h?: number }) {
  return <div className="skeleton" style={{ width: w, height: h }} aria-hidden="true" />;
}

/** "Working on it": an animated ring plus a label a screen reader announces once (`role="status"`).
 *  With `prefers-reduced-motion` the ring stops spinning (styles.css) and the label carries the state. */
export function Spinner({ label, size = 16 }: { label: string; size?: number }) {
  return (
    <span className="spinner-wrap" role="status">
      <span className="spinner" style={{ width: size, height: size }} aria-hidden="true" />
      <span className="visually-hidden">{label}</span>
    </span>
  );
}

export function Segmented<T extends string>({ options, value, onChange, label }: {
  options: { value: T; label: string }[]; value: T; onChange: (v: T) => void; label: string;
}) {
  return (
    <div className="seg" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  );
}

export type StepState = "todo" | "active" | "done" | "error";

/** Horizontal progress: one node per step; `data-n` carries the number, state colours it. */
export function Stepper({ steps }: { steps: { label: string; state: StepState }[] }) {
  return (
    <ol className="stepper" aria-label="tiến trình lệnh">
      {steps.map((s, i) => (
        <li key={s.label} data-n={s.state === "done" ? "✓" : i + 1} data-state={s.state} aria-current={s.state === "active" ? "step" : undefined}>{s.label}</li>
      ))}
    </ol>
  );
}

/** `0x7099…79c8` — enough to recognise an address in a chip; the full one stays in `title`. */
export function shortAddr(a: string): string {
  return a.length > 12 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a;
}

export function when(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("vi-VN", { timeZone: "UTC", timeZoneName: "short" });
}

/** A coin mark for a token symbol: its initials on a colour picked from the symbol, so the same token always
 *  wears the same colour on every page. No image is fetched. */
const COIN_TONES = ["#3352e8", "#0f9b8e", "#c2410c", "#7c3aed", "#0369a1", "#b45309"];
export function TokenIcon({ symbol, size = 20 }: { symbol: string; size?: number }) {
  let h = 0;
  for (const c of symbol) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return (
    <span className="coin" aria-hidden="true"
          style={{ width: size, height: size, fontSize: Math.round(size * 0.42), background: COIN_TONES[h % COIN_TONES.length] }}>
      {symbol.length > 1 ? symbol[0] + symbol[symbol.length - 1] : symbol}
    </span>
  );
}

/** The pair of overlapping coin marks used next to a pair name. */
export function PairIcon({ a, b, size = 22 }: { a: string; b: string; size?: number }) {
  return <span className="pair-icon"><TokenIcon symbol={a} size={size} /><TokenIcon symbol={b} size={size} /></span>;
}

/** Text tabs in the panel header (exchange style). Buttons with aria-pressed, like `Segmented`, so they stay
 *  plain toggle buttons for assistive tech; the panel below is whatever the caller renders for `value`. */
export function PanelTabs<T extends string>({ options, value, onChange, label }: {
  options: { value: T; label: ReactNode }[]; value: T; onChange: (v: T) => void; label: string;
}) {
  return (
    <div className="ptabs" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  );
}
