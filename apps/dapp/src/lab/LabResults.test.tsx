// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LabResults } from "./LabResults.js";

// Shapes as the pipeline writes them (see lab/tests/test_dashboard.py): per-side manifests carry
// attack_succeeded + controls.disabled; a raw generic-runner run has only the evaluator outcome;
// a cycle manifest carries the verdict.
const bundle = { generated_at: "2026-12-08T00:00:00Z", figures: ["cve-status.png"], runs: [
  { run_id: "D-raw-vuln", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", sample_count: 1, attack_succeeded: true, controls: null, disabled_control: null, created_at: "2026-12-08T04:00:00Z" },
  { run_id: "D-vuln", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", sample_count: 111, attack_succeeded: true, controls: { disabled: ["SEC-C01"] }, created_at: "2026-12-08T04:00:01Z" },
  { run_id: "D-fix", track: "D", profile: "fixed", status: "completed", outcome: "blocked", sample_count: 111, attack_succeeded: false, controls: { disabled: [] }, created_at: "2026-12-08T04:00:01Z" },
  { run_id: "D-cycle", track: "D", profile: "cycle", status: "completed", outcome: "fixed_verified", sample_count: 2, attack_succeeded: null, controls: null, created_at: "2026-12-08T04:00:02Z" },
  { run_id: "E-20261207", track: "E", profile: "E_nonce_bias", status: "timed_out", outcome: "not_recovered", sample_count: 10 },
] };

afterEach(() => vi.unstubAllGlobals());
const stub = (body: unknown, status = 200) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));

describe("LabResults (read-only evidence table)", () => {
  it("lists every run including failed/timed-out ones and the control that was switched off", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findAllByTestId("lab-row")).toHaveLength(5);
    expect(screen.getByTestId("lab-track-D")).toHaveTextContent("4 run");
    expect(screen.getByTestId("lab-track-E")).toHaveTextContent("1 run · 1 lỗi/timeout");
    // the manifest's own control list is what the column shows (the old code read a key that never existed)
    expect(screen.getAllByText("SEC-C01").length).toBeGreaterThanOrEqual(2);   // track card + the table cell
    expect(screen.getAllByText("thành công")).toHaveLength(2);   // fault-profile side: the attack got through
    expect(screen.getAllByText("bị chặn")).toHaveLength(2);       // fixed side: outcome label + attack badge
    // the verdict is labelled in Vietnamese, with the raw code kept, and sits on top (newest first)
    expect(screen.getByText("đã vá — tấn công bị chặn")).toBeInTheDocument();
    expect(screen.getAllByTestId("lab-row").map((row) => row.querySelector("td")?.textContent)).toEqual(["D-cycle", "D-vuln", "D-fix", "D-raw-vuln", "E-20261207"]);
    expect(screen.getByRole("img", { name: "cve-status.png" })).toHaveAttribute("src", "/lab/figures/cve-status.png");
    expect(screen.queryByRole("button", { name: /chạy|run/i })).toBeNull(); // nothing here starts a run
  });
  it("filters by track/profile/search without dropping anything by default", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findAllByTestId("lab-row")).toHaveLength(5);
    fireEvent.click(screen.getByRole("button", { name: /^Track D$/i }));
    expect(screen.getAllByTestId("lab-row")).toHaveLength(4);
    expect(screen.queryAllByText("SEC-C01").length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText("lọc theo profile"), { target: { value: "fixed" } });
    expect(screen.getAllByTestId("lab-row")).toHaveLength(1);
    expect(screen.getByTestId("lab-row")).toHaveTextContent("D-fix");
    fireEvent.click(screen.getByRole("button", { name: /mọi track/i }));
    fireEvent.change(screen.getByLabelText("Tìm kiếm"), { target: { value: "timed" } });
    // "timed" is the status, not part of the searched fields → nothing matches and the empty state says so
    expect(screen.queryByTestId("lab-row")).toBeNull();
    expect(screen.getByText("Không run nào khớp bộ lọc")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("lọc theo profile"), { target: { value: "all" } });
    fireEvent.change(screen.getByLabelText("Tìm kiếm"), { target: { value: "E-2026" } });
    expect(screen.getAllByTestId("lab-row")).toHaveLength(1);
  });

  it("pairs the fault-profile and fixed side of a track from the runs and expands a row", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    const pair = await screen.findByTestId("lab-pair-D");
    expect(pair).toHaveTextContent("recovered");
    expect(pair).toHaveTextContent("blocked");
    expect(screen.getByTestId("lab-track-card-D")).toHaveTextContent("SEC-C01");
    expect(screen.getByTestId("lab-kpi-verified")).toHaveTextContent("1");
    expect(screen.getByTestId("lab-kpi-broken")).toHaveTextContent("1");
    expect(screen.queryByTestId("lab-track-card-E")).toHaveTextContent("chưa có run");
    fireEvent.click(screen.getAllByTestId("lab-row")[0]);
    expect(screen.getByTestId("lab-row-detail")).toHaveTextContent("created_at");
    expect(screen.getByTestId("lab-row-detail")).toHaveTextContent("controls (manifest)");
  });

  it("explains how to produce the bundle when it is missing", async () => {
    stub({}, 404);
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findByTestId("lab-empty")).toHaveTextContent(/make dashboard/);
  });
  it("shows a load error", async () => {
    stub({}, 500);
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findByTestId("lab-error")).toHaveTextContent("500");
  });
});
