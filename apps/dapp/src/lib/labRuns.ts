/** Read-only lab evidence: the operator's runs (runs/**\/manifest.json) bundled by the dashboard. */
export interface LabRun {
  run_id: string;
  track: string;
  profile: string;
  status: string;
  outcome: string;
  sample_count: number | null;
  /** As written in the manifest: `controls: { disabled: ["SEC-C01", …] }`. */
  controls?: { disabled?: string[] } | null;
  /** Flattened by the bundle for display (same list, comma separated). */
  disabled_control?: string | null;
  created_at?: string;
  source_type?: string;
  curve?: string;
  build?: string;
  /** true = the (unchanged) attack got through this target; false = blocked. */
  attack_succeeded?: boolean | null;
}

/** Vietnamese label for the outcome codes the manifests use; an unknown code is shown as is. */
const OUTCOME_VI: Record<string, string> = {
  fixed_verified: "đã vá — tấn công bị chặn",
  not_fixed: "chưa đủ — tấn công vẫn thành công",
  attack_never_worked: "tấn công không thành công ngay từ đầu",
  recovered: "hồi được khóa",
  bypassed: "bỏ qua được kiểm tra",
  accepted_invalid: "chữ ký không hợp lệ vẫn được nhận",
  detected: "phát hiện rò rỉ timing",
  blocked: "bị chặn",
  enforced: "bị từ chối",
  not_detected: "không phát hiện rò rỉ",
  not_recovered: "không hồi được khóa",
};

export function outcomeLabel(outcome: string): string {
  return OUTCOME_VI[outcome] ?? outcome;
}

/** Controls switched off in this run, for display: the manifest list, or the flattened copy. */
export function disabledControls(r: Pick<LabRun, "controls" | "disabled_control">): string | null {
  const list = r.controls?.disabled;
  if (Array.isArray(list) && list.length) return list.join(", ");
  return r.disabled_control || null;
}

/** Newest first, so the latest cycle verdict sits on top instead of under the raw runs it is made of.
 *  `created_at` has one-second resolution, so a whole cycle can share one timestamp: on a tie the
 *  verdict row (profile "cycle") goes first — it is the last thing written and the one worth reading. */
export function newestFirst<T extends Pick<LabRun, "created_at" | "profile">>(runs: T[]): T[] {
  return [...runs].sort((a, b) =>
    (b.created_at ?? "").localeCompare(a.created_at ?? "") || Number(b.profile === "cycle") - Number(a.profile === "cycle"));
}

/** Tone of an outcome label, so a proven fix reads green and a still-working attack reads red. */
export function outcomeTone(outcome: string, attack: boolean | null | undefined): "ok" | "pending" | "bad" {
  if (attack === true || /^(recovered|bypassed|accepted_invalid|not_fixed|regressed)$/.test(outcome)) return "bad";
  if (attack === false || /^(blocked|enforced|fixed_verified|not_detected|not_recovered)$/.test(outcome)) return "ok";
  return "pending";
}

export interface LabBundle { generated_at: string; runs: LabRun[]; figures: string[] }

export async function fetchLabRuns(url: string, signal?: AbortSignal): Promise<LabBundle> {
  const res = await fetch(url, { signal });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const b = (await res.json()) as Partial<LabBundle>;
  if (!Array.isArray(b.runs)) throw new Error("lab-runs.json không có mảng runs");
  const runs = b.runs.filter((r) => r && typeof r.run_id === "string" && typeof r.track === "string" && typeof r.status === "string");
  return { generated_at: b.generated_at ?? "", runs, figures: Array.isArray(b.figures) ? b.figures.filter((f) => /^[a-z0-9-]+\.png$/.test(f)) : [] };
}

export const TRACK_ORDER = ["A", "B", "C", "D", "E", "F", "G", "H"];

export function trackCounts(runs: LabRun[]): { track: string; total: number; bad: number }[] {
  const seen = new Set<string>();
  const tracks = [...runs.map((r) => r.track)].sort((a, b) => (TRACK_ORDER.indexOf(a) + 100) % 100 - (TRACK_ORDER.indexOf(b) + 100) % 100 || a.localeCompare(b));
  return tracks.filter((t) => seen.has(t) ? false : (seen.add(t), true)).map((t) => {
    const own = runs.filter((r) => r.track === t);
    return { track: t, total: own.length, bad: own.filter((r) => r.status !== "completed").length };
  });
}
