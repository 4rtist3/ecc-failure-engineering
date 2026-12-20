// @vitest-environment jsdom
import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { View } from "../overview/Overview.js";
import { INITIAL_DEMO } from "./demoScenario.js";
import { DemoGuide, DemoGuideButton } from "./DemoGuide.js";

/** The topbar button plus the drawer it controls, wired the way App wires them. */
function Harness({ onNavigate = vi.fn() }: { onNavigate?: (view: View) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <DemoGuideButton state={INITIAL_DEMO} open={open} onOpen={() => setOpen(true)} />
      <DemoGuide state={INITIAL_DEMO} open={open} onClose={() => setOpen(false)}
                 onNavigate={onNavigate} onMarkDone={vi.fn()} onRestart={vi.fn()} />
    </>
  );
}

const focusables = (root: HTMLElement) => Array.from(root.querySelectorAll<HTMLElement>("button:not(:disabled)"));

describe("DemoGuide — the drawer behaves like a modal dialog", () => {
  it("says which dialog the trigger opens", () => {
    render(<Harness />);
    const trigger = screen.getByTestId("demo-open");
    expect(trigger).toHaveAttribute("aria-haspopup", "dialog");
    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(trigger).toHaveAttribute("aria-controls", "demo-drawer");
    expect(screen.queryByRole("dialog")).toBeNull();
    fireEvent.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    const dialog = screen.getByRole("dialog", { name: "Kịch bản demo" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAttribute("id", "demo-drawer");
  });

  it("moves the focus inside and keeps Tab in the drawer", () => {
    render(<Harness />);
    const trigger = screen.getByTestId("demo-open");
    trigger.focus();
    fireEvent.click(trigger);
    const list = focusables(screen.getByRole("dialog"));
    expect(list.length).toBeGreaterThan(2);
    expect(document.activeElement).toBe(list[0]); // the close button, not the page behind the drawer

    fireEvent.keyDown(window, { key: "Tab", shiftKey: true }); // from the first control → the last
    expect(document.activeElement).toBe(list[list.length - 1]);
    fireEvent.keyDown(window, { key: "Tab" }); // from the last control → the first
    expect(document.activeElement).toBe(list[0]);

    list[1].focus(); // in the middle the browser's own order applies: nothing is hijacked
    expect(fireEvent.keyDown(window, { key: "Tab" })).toBe(true);
    expect(document.activeElement).toBe(list[1]);
  });

  it("Escape closes the drawer and hands the focus back to the trigger", () => {
    render(<Harness />);
    const trigger = screen.getByTestId("demo-open");
    trigger.focus();
    fireEvent.click(trigger);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("navigating from the drawer closes it without stealing the focus back", () => {
    const onNavigate = vi.fn();
    render(<Harness onNavigate={onNavigate} />);
    const trigger = screen.getByTestId("demo-open");
    trigger.focus();
    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole("button", { name: /đến trang/i }));
    expect(onNavigate).toHaveBeenCalledWith("overview");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).not.toBe(trigger); // the page decides where the focus goes next
  });
});
