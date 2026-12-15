import { afterEach, describe, expect, it, vi } from "vitest";
import { disabledControls, fetchLabRuns, newestFirst, outcomeLabel, trackCounts } from "./labRuns.js";

afterEach(() => vi.unstubAllGlobals());

describe("lab evidence bundle", () => {
  it("loads runs and keeps only safe figure names", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ generated_at: "t", figures: ["cve-status.png", "../etc/passwd", "x.svg"],
      runs: [{ run_id: "D-1", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", sample_count: 111 }, { junk: true }] }))));
    const b = await fetchLabRuns("/lab/lab-runs.json");
    expect(b.runs).toHaveLength(1);
    expect(b.figures).toEqual(["cve-status.png"]);
  });
  it("fails loudly on a bad bundle", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ nope: 1 }))));
    await expect(fetchLabRuns("/lab/lab-runs.json")).rejects.toThrow(/runs/);
  });
  it("counts runs per track and flags non-completed ones (failures are kept, not hidden)", () => {
    const run = (track: string, status: string) => ({ run_id: `${track}-${status}`, track, profile: "D_missing_validation", status, outcome: "x", sample_count: 1 });
    expect(trackCounts([run("E", "completed"), run("E", "timed_out"), run("D", "completed"), run("B", "failed")]))
      .toEqual([{ track: "B", total: 1, bad: 1 }, { track: "D", total: 1, bad: 0 }, { track: "E", total: 2, bad: 1 }]);
  });
  it("labels the outcome codes the manifests really write, and never invents one", () => {
    expect(outcomeLabel("fixed_verified")).toBe("đã vá — tấn công bị chặn");
    expect(outcomeLabel("blocked")).toBe("bị chặn");
    expect(outcomeLabel("something_new")).toBe("something_new");
  });
  it("reads the control list from the manifest shape (controls.disabled), with the flattened copy as fallback", () => {
    expect(disabledControls({ controls: { disabled: ["SEC-C01", "SEC-N01"] } })).toBe("SEC-C01, SEC-N01");
    expect(disabledControls({ controls: { disabled: [] } })).toBeNull();
    expect(disabledControls({ controls: null })).toBeNull();
    expect(disabledControls({ disabled_control: "SEC-C01" })).toBe("SEC-C01");
  });
  it("puts the newest run first so a cycle verdict is not buried under its raw runs", () => {
    const r = (run_id: string, profile: string, created_at?: string) => ({ run_id, track: "D", profile, status: "completed", outcome: "fixed_verified", sample_count: 1, created_at });
    const sameSecond = [r("vuln", "D_missing_validation", "2026-12-08T04:00:01Z"), r("verdict", "cycle", "2026-12-08T04:00:01Z"), r("fix", "fixed", "2026-12-08T04:00:01Z")];
    expect(newestFirst([...sameSecond, r("older", "cycle", "2026-12-08T04:00:00Z")]).map((x) => x.run_id))
      .toEqual(["verdict", "vuln", "fix", "older"]);
  });
});
