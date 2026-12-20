// @vitest-environment jsdom
import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FAULT_PROFILE_BY_TRACK } from "../lib/config.js";
import { LabResults } from "./LabResults.js";
import { TRACKS } from "./trackInfo.js";

// The fault profile comes from the config module, so this file never spells one out: the view is read-only
// evidence and the profile is data, not a switch.
const D = FAULT_PROFILE_BY_TRACK.D;

const bundle = {
  generated_at: "2026-12-08T00:00:00Z",
  figures: ["cve-status.png"],
  runs: [
    { run_id: "D-vuln", track: "D", profile: D, status: "completed", outcome: "recovered", sample_count: 111, attack_succeeded: true, controls: { disabled: ["SEC-C01"] }, created_at: "2026-12-08T04:00:00Z" },
    { run_id: "D-fix", track: "D", profile: "fixed", status: "completed", outcome: "blocked", sample_count: 111, attack_succeeded: false, controls: { disabled: [] }, created_at: "2026-12-08T04:00:01Z" },
    { run_id: "D-cycle", track: "D", profile: "cycle", status: "completed", outcome: "fixed_verified", sample_count: 2, attack_succeeded: null, controls: null, created_at: "2026-12-08T04:00:02Z" },
    { run_id: "E-cycle", track: "E", profile: "cycle", status: "completed", outcome: "not_fixed", sample_count: 2, attack_succeeded: true, controls: null, created_at: "2026-12-08T04:00:03Z" },
  ],
};

afterEach(() => vi.unstubAllGlobals());
const stub = (body: unknown, status = 200) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));

describe("LabResults — before/after evidence a reader can actually read", () => {
  it("states the same attack on both sides of a track pair, straight from the manifests", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    const pair = await screen.findByTestId("lab-pair-D");
    const sides = pair.querySelectorAll(".pair-side");
    expect(sides).toHaveLength(2);
    expect(sides[0]).toHaveTextContent("xuyên qua"); // the faulty build let it through
    expect(sides[1]).toHaveTextContent("chặn lại"); // the patched build stopped it
    expect(sides[0]).toHaveTextContent(TRACKS.D.vulnerable); // the one parameter that differs
    expect(sides[1]).toHaveTextContent(TRACKS.D.fixed);
    expect(sides[0]).toHaveTextContent("SEC-C01");
    expect(sides[0]).toHaveTextContent("111");
    expect(sides[1]).toHaveTextContent("111"); // same corpus, same seed
  });

  it("says in words what the cycle verdict proved", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findByTestId("lab-track-card-D")).toHaveTextContent("Cùng một tấn công: xuyên qua ở bản lỗi, chặn lại ở bản vá.");
    expect(screen.getByTestId("lab-track-card-E")).toHaveTextContent("Đổi parameter rồi mà tấn công vẫn xuyên qua");
    expect(screen.getByTestId("lab-kpi-verified")).toHaveTextContent("1");
    expect(screen.getByTestId("lab-kpi-not-fixed")).toHaveTextContent("1");
    expect(screen.getByTestId("lab-kpi-never")).toHaveTextContent("0");
  });

  it("opens a row from the keyboard and closes it again", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    const row = (await screen.findAllByTestId("lab-row"))[0];
    const toggle = within(row).getByRole("button", { name: /chi tiết/i });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    const detailId = toggle.getAttribute("aria-controls") ?? "";
    expect(document.getElementById(detailId)).toBeNull();

    fireEvent.click(toggle); // Enter/Space reach the very same handler
    const detail = screen.getByTestId("lab-row-detail");
    expect(detail).toHaveAttribute("id", detailId);
    expect(screen.getAllByTestId("lab-row-detail")).toHaveLength(1); // one click, one toggle
    expect(within(row).getByRole("button", { name: /chi tiết/i })).toHaveAttribute("aria-expanded", "true");

    fireEvent.click(within(row).getByRole("button", { name: /chi tiết/i }));
    expect(screen.queryByTestId("lab-row-detail")).toBeNull();
  });

  it("captions the table and labels every cell for the narrow layout", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    const table = await screen.findByRole("table");
    expect(table.querySelector("caption")).toHaveTextContent(/danh sách run/i);
    const rows = screen.getAllByTestId("lab-row");
    expect(rows).toHaveLength(4);
    for (const row of rows) {
      const cells = Array.from(row.querySelectorAll("td"));
      expect(cells).toHaveLength(9);
      for (const td of cells) expect(td).toHaveAttribute("data-label");
    }
  });

  it("describes each chart with its caption", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    const img = await screen.findByRole("img", { name: "cve-status.png" });
    const caption = document.getElementById(img.getAttribute("aria-describedby") ?? "");
    expect(caption?.tagName).toBe("FIGCAPTION");
    expect(caption).toHaveTextContent("Trạng thái các CVE trong dossier D7");
  });

  it("announces how many runs the filters left", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    await screen.findAllByTestId("lab-row");
    expect(screen.getByRole("status")).toHaveTextContent("4 trên 4 run");
    fireEvent.click(screen.getByRole("button", { name: /^Track D$/i }));
    expect(screen.getByRole("status")).toHaveTextContent("3 trên 4 run");
  });

  it("offers a way back when a filter matches nothing", async () => {
    stub(bundle);
    render(<LabResults url="/lab/lab-runs.json" />);
    await screen.findAllByTestId("lab-row");
    fireEvent.change(screen.getByLabelText("Tìm kiếm"), { target: { value: "không tồn tại" } });
    expect(screen.queryByTestId("lab-row")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /xóa bộ lọc/i }));
    expect(screen.getAllByTestId("lab-row")).toHaveLength(4);
  });

  it("retries a failed load instead of leaving a dead page", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", vi.fn(async () => {
      calls += 1;
      return calls === 1 ? new Response("", { status: 500 }) : new Response(JSON.stringify(bundle), { status: 200 });
    }));
    render(<LabResults url="/lab/lab-runs.json" />);
    expect(await screen.findByTestId("lab-error")).toHaveTextContent("500");
    fireEvent.click(screen.getByRole("button", { name: /tải lại/i }));
    expect(await screen.findAllByTestId("lab-row")).toHaveLength(4);
    expect(calls).toBe(2);
  });
});
