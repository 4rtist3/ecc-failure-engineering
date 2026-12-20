// @vitest-environment jsdom
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeToggle } from "./ThemeToggle.js";

const KEY = "ecclab.theme";

/** A controllable prefers-color-scheme: the test flips `matches` and fires the listeners the component registered. */
function stubSystem(dark: boolean) {
  const listeners = new Set<() => void>();
  const mq = {
    matches: dark,
    media: "(prefers-color-scheme: dark)",
    addEventListener: (_type: string, cb: () => void) => { listeners.add(cb); },
    removeEventListener: (_type: string, cb: () => void) => { listeners.delete(cb); },
    addListener: () => {}, removeListener: () => {}, onchange: null, dispatchEvent: () => false,
  };
  vi.stubGlobal("matchMedia", vi.fn(() => mq));
  return {
    set(next: boolean) {
      mq.matches = next;
      act(() => { listeners.forEach((l) => l()); });
    },
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
});

describe("ThemeToggle", () => {
  it("is one button with a fixed name; pressed means the dark palette is on", () => {
    stubSystem(false);
    render(<ThemeToggle />);
    const btn = screen.getByRole("button", { name: "Chế độ tối" });
    expect(btn).toHaveAttribute("aria-pressed", "false");
    expect(btn).toHaveAttribute("data-testid", "theme-toggle");
    expect(document.documentElement).not.toHaveAttribute("data-theme"); // nothing pinned: the system decides
  });

  it("pins the choice on <html> and remembers it for the next visit", () => {
    stubSystem(false);
    render(<ThemeToggle />);
    const btn = screen.getByRole("button", { name: "Chế độ tối" });
    fireEvent.click(btn);
    expect(btn).toHaveAttribute("aria-pressed", "true");
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    expect(window.localStorage.getItem(KEY)).toBe("dark");
    fireEvent.click(btn);
    expect(btn).toHaveAttribute("aria-pressed", "false");
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    expect(window.localStorage.getItem(KEY)).toBe("light");
  });

  it("follows the system until the visitor pins a palette", () => {
    const system = stubSystem(true); // the OS asks for dark
    render(<ThemeToggle />);
    const btn = screen.getByRole("button", { name: "Chế độ tối" });
    expect(btn).toHaveAttribute("aria-pressed", "true");
    expect(document.documentElement).not.toHaveAttribute("data-theme");
    fireEvent.click(btn); // pin the light palette
    expect(btn).toHaveAttribute("aria-pressed", "false");
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    system.set(false);
    system.set(true); // the OS flips back and forth; the pinned choice wins
    expect(btn).toHaveAttribute("aria-pressed", "false");
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
  });

  it("starts from the remembered choice and ignores the system afterwards", () => {
    window.localStorage.setItem(KEY, "light");
    const system = stubSystem(true);
    render(<ThemeToggle />);
    const btn = screen.getByRole("button", { name: "Chế độ tối" });
    expect(btn).toHaveAttribute("aria-pressed", "false");
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    system.set(false);
    expect(btn).toHaveAttribute("aria-pressed", "false");
  });
});
