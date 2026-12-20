// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { applyTheme, initTheme, rememberTheme, storedTheme, systemTheme } from "./theme.js";

/** The key the module uses; the DApp must not grow a second one. */
const KEY = "ecclab.theme";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
});

describe("theme", () => {
  it("reads nothing from a clean page and remembers an explicit choice", () => {
    expect(storedTheme()).toBeNull();
    rememberTheme("dark");
    expect(window.localStorage.getItem(KEY)).toBe("dark");
    expect(storedTheme()).toBe("dark");
    rememberTheme("light");
    expect(storedTheme()).toBe("light");
  });

  it("ignores a stored value that is not one of the two palettes", () => {
    window.localStorage.setItem(KEY, "sepia");
    expect(storedTheme()).toBeNull();
  });

  it("falls back to the system when storage is unavailable (private mode, blocked cookies)", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("denied"); });
    expect(storedTheme()).toBeNull();
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("denied"); });
    expect(() => rememberTheme("dark")).not.toThrow();
  });

  it("asks the OS, and answers light when matchMedia is missing", () => {
    expect(systemTheme()).toBe("light"); // jsdom has no matchMedia
    vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: true })));
    expect(systemTheme()).toBe("dark");
    vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: false })));
    expect(systemTheme()).toBe("light");
  });

  it("mirrors the choice on <html> and removes it to follow the system again", () => {
    applyTheme("dark");
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    applyTheme("light");
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    applyTheme(null);
    expect(document.documentElement).not.toHaveAttribute("data-theme");
  });

  it("initTheme applies the remembered choice before the first render", () => {
    rememberTheme("dark");
    expect(initTheme()).toBe("dark");
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    window.localStorage.clear();
    expect(initTheme()).toBeNull();
    expect(document.documentElement).not.toHaveAttribute("data-theme");
  });
});
