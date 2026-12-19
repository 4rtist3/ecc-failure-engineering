// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DEMO_STEPS, INITIAL_DEMO, currentStep, doneCount, isDone, markDone } from "./demoScenario.js";
import { DemoGuide, DemoGuideButton } from "./DemoGuide.js";

describe("demoScenario", () => {
  it("has 8 ordered steps (the browser part of demo-15-20.md, replay probe included) and starts at step 1", () => {
    expect(DEMO_STEPS.map((s) => s.id)).toEqual(["connect", "fund", "quote", "sign", "confirm", "replay", "attack", "fixed"]);
    expect(DEMO_STEPS.map((s) => s.view)).toEqual(["overview", "swap", "swap", "swap", "history", "swap", "lab", "lab"]);
    expect(currentStep(INITIAL_DEMO)).toEqual({ index: 0, step: DEMO_STEPS[0] });
    expect(doneCount(INITIAL_DEMO)).toBe(0);
    for (const s of DEMO_STEPS) expect(s.narrator.length).toBeGreaterThan(40);
  });
  it("advances only on real session facts; the swap part alone leaves the lab part open", () => {
    const mid = { ...INITIAL_DEMO, connected: true, funded: true, quoted: true, submitted: true, confirmed: true };
    expect(doneCount(mid)).toBe(5);
    expect(currentStep(mid).step?.id).toBe("replay");
    const all = { ...mid, replayed: true, attackShown: true, fixedShown: true };
    expect(doneCount(all)).toBe(8);
    expect(currentStep(all).step).toBeNull();
  });
  it("N07: markDone records a PRESENTED step, never an observed fact; unknown id is a no-op", () => {
    expect(markDone(INITIAL_DEMO, "quote")).toEqual({ ...INITIAL_DEMO, presented: ["quote"] });
    expect(markDone(INITIAL_DEMO, "replay")).toEqual({ ...INITIAL_DEMO, presented: ["replay"] });
    expect(markDone(INITIAL_DEMO, "fixed")).toEqual({ ...INITIAL_DEMO, presented: ["fixed"] });
    expect(markDone(INITIAL_DEMO, "nope")).toBe(INITIAL_DEMO);
    const ticked = markDone(INITIAL_DEMO, "replay");
    expect(doneCount(ticked)).toBe(1); // the progress bar moves…
    expect(ticked.replayed).toBe(false); // …but the session never observed a replay verdict
    expect(isDone(ticked, DEMO_STEPS[5])).toBe(true);
    expect(markDone(ticked, "replay")).toBe(ticked); // idempotent
  });
});

describe("DemoGuide drawer", () => {
  const base = { open: true, onClose: vi.fn(), onNavigate: vi.fn(), onMarkDone: vi.fn(), onRestart: vi.fn() };

  it("is not in the DOM while closed; the button shows live progress", () => {
    render(<DemoGuide state={INITIAL_DEMO} {...base} open={false} />);
    expect(screen.queryByTestId("demo-drawer")).toBeNull();
    render(<DemoGuideButton state={{ ...INITIAL_DEMO, connected: true }} onOpen={base.onNavigate} />);
    expect(screen.getByTestId("demo-progress")).toHaveTextContent("1/8");
    fireEvent.click(screen.getByTestId("demo-open"));
    expect(base.onNavigate).toHaveBeenCalled();
  });

  it("opens on the first unfinished step with its narrator; 'Đến trang' navigates and closes", () => {
    render(<DemoGuide state={{ ...INITIAL_DEMO, connected: true, funded: true }} {...base} />);
    const drawer = screen.getByTestId("demo-drawer");
    expect(drawer).toHaveTextContent("2/8");
    expect(screen.getByTestId("demo-step-quote")).toHaveAttribute("data-state", "todo");
    expect(screen.getByTestId("demo-step-connect")).toHaveAttribute("data-state", "done");
    expect(screen.getByTestId("demo-narrator")).toHaveTextContent("Quote gọi thẳng hợp đồng pool");
    fireEvent.click(screen.getByRole("button", { name: /đến trang/i }));
    expect(base.onNavigate).toHaveBeenCalledWith("swap");
    expect(base.onClose).toHaveBeenCalled();
  });

  it("'Đánh dấu đã trình bày' is offered only for an unfinished step and goes through the callback", () => {
    render(<DemoGuide state={INITIAL_DEMO} {...base} />);
    fireEvent.click(screen.getByTestId("demo-step-fixed"));
    fireEvent.click(screen.getByRole("button", { name: /đánh dấu đã trình bày/i }));
    expect(base.onMarkDone).toHaveBeenCalledWith("fixed");
    expect(screen.getByRole("button", { name: /bắt đầu lại/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /đóng kịch bản/i }));
    expect(base.onClose).toHaveBeenCalled();
  });

  it("N07: a step ticked by hand renders as 'presented', never as an observed 'done'", () => {
    render(<DemoGuide state={markDone(INITIAL_DEMO, "replay")} {...base} />);
    expect(screen.getByTestId("demo-step-replay")).toHaveAttribute("data-state", "presented");
    expect(screen.getByTestId("demo-step-connect")).toHaveAttribute("data-state", "todo");
    expect(screen.getByTestId("demo-progress-drawer")).toHaveTextContent("1/8");
    // a step that really happened still renders as done
    render(<DemoGuide state={{ ...markDone(INITIAL_DEMO, "replay"), replayed: true }} {...base} />);
    expect(screen.getAllByTestId("demo-step-replay")[1]).toHaveAttribute("data-state", "done");
  });

  it("Escape closes the drawer", () => {
    render(<DemoGuide state={INITIAL_DEMO} {...base} />);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(base.onClose).toHaveBeenCalled();
  });
});
