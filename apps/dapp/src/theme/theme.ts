/** Light/dark theme: the visitor's explicit choice (`data-theme` on <html>, remembered in localStorage) or,
 *  without one, whatever the system says. The two palettes themselves live in styles.css — this file only
 *  decides WHICH block applies, so a reload never flashes the wrong colours and a system change still
 *  re-colours a page nobody pinned. */

export type Theme = "light" | "dark";

const KEY = "ecclab.theme";

/** The remembered choice, or null when the visitor never made one (or storage is unavailable). */
export function storedTheme(): Theme | null {
  try {
    const v = window.localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null; // private mode / storage disabled: follow the system instead of failing
  }
}

/** What the OS asks for right now. */
export function systemTheme(): Theme {
  try {
    return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  } catch {
    return "light";
  }
}

/** null = follow the system (no attribute at all), otherwise the explicit choice. */
export function applyTheme(theme: Theme | null): void {
  const root = document.documentElement;
  if (theme) root.setAttribute("data-theme", theme);
  else root.removeAttribute("data-theme");
}

export function rememberTheme(theme: Theme): void {
  try {
    window.localStorage.setItem(KEY, theme);
  } catch {
    /* nothing to remember it in; the choice still applies to this page */
  }
}

/** Call once before the first render: applies the remembered choice so the first paint is already right. */
export function initTheme(): Theme | null {
  const stored = storedTheme();
  applyTheme(stored);
  return stored;
}
