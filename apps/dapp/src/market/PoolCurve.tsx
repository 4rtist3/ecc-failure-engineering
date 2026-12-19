import { curvePoints } from "../lib/poolMath.js";

export interface PoolCurveProps { r0: bigint; r1: bigint; symbol0: string; symbol1: string; /** human units of symbol1 per 1 symbol0 */ priceLabel: string }

const W = 560, H = 300, PAD = { l: 52, r: 16, t: 16, b: 36 };

/** x·y = k of the pool, drawn from the reserves, with the current point marked. Display only. */
export function PoolCurve({ r0, r1, symbol0, symbol1, priceLabel }: PoolCurveProps) {
  const pts = curvePoints(r0, r1);
  if (r0 <= 0n || r1 <= 0n) return <p className="muted">Pool chưa có thanh khoản.</p>;
  if (pts.length < 2) return <p className="muted" data-testid="pool-curve-too-small">Pool quá nhỏ để vẽ đường cong (reserve chỉ vài base unit).</p>;
  const xs = pts.map((p) => Number(p.x));
  const ys = pts.map((p) => Number(p.y));
  const minX = Math.min(...xs), maxX = Math.max(...xs), maxY = Math.max(...ys);
  if (maxX <= minX || maxY <= 0) return <p className="muted" data-testid="pool-curve-too-small">Pool quá nhỏ để vẽ đường cong (reserve chỉ vài base unit).</p>;
  const sx = (x: bigint) => PAD.l + ((Number(x) - minX) / (maxX - minX)) * (W - PAD.l - PAD.r);
  const sy = (y: bigint) => H - PAD.b - (Number(y) / maxY) * (H - PAD.t - PAD.b);
  const d = pts.map((p, i) => `${i ? "L" : "M"}${sx(p.x).toFixed(1)},${sy(p.y).toFixed(1)}`).join(" ");
  const cx = sx(r0), cy = sy(r1);
  const ticks = [0, 1, 2, 3, 4];
  return (
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Đường cong pool ${symbol0}/${symbol1}`} style={{ width: "100%", height: "auto" }} data-testid="pool-curve">
      <defs>
        <linearGradient id="curveFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity=".28" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity=".02" />
        </linearGradient>
      </defs>
      {ticks.map((t) => {
        const x = PAD.l + (t / 4) * (W - PAD.l - PAD.r);
        const y = PAD.t + (t / 4) * (H - PAD.t - PAD.b);
        return (<g key={t} stroke="var(--line)" strokeDasharray="3 4">
          <line x1={x} y1={PAD.t} x2={x} y2={H - PAD.b} />
          <line x1={PAD.l} y1={y} x2={W - PAD.r} y2={y} />
        </g>);
      })}
      <path d={`${d} L${sx(pts[pts.length - 1].x).toFixed(1)},${H - PAD.b} L${sx(pts[0].x).toFixed(1)},${H - PAD.b} Z`} fill="url(#curveFill)" />
      <path d={d} fill="none" stroke="var(--accent)" strokeWidth={2.2} />
      <line x1={cx} y1={cy} x2={cx} y2={H - PAD.b} stroke="var(--ink-2)" strokeDasharray="4 4" strokeWidth={1} />
      <line x1={PAD.l} y1={cy} x2={cx} y2={cy} stroke="var(--ink-2)" strokeDasharray="4 4" strokeWidth={1} />
      <circle cx={cx} cy={cy} r={6} fill="var(--accent)" stroke="var(--panel)" strokeWidth={2.5} />
      <text x={Math.min(cx + 10, W - PAD.r - 120)} y={Math.max(cy - 10, PAD.t + 12)} fontSize={11} fontWeight={700} fill="var(--ink)" textAnchor="start">
        1 {symbol0} ≈ {priceLabel} {symbol1}
      </text>
      <text x={W - PAD.r} y={H - 10} fontSize={11} fill="var(--muted)" textAnchor="end">{symbol0} (reserve)</text>
      <text x={12} y={PAD.t + 10} fontSize={11} fill="var(--muted)">{symbol1} (reserve)</text>
    </svg>
  );
}
