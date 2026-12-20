import { useEffect, useState } from "react";
import { Icon } from "../ui.js";
import { applyTheme, rememberTheme, storedTheme, systemTheme, type Theme } from "./theme.js";

/** Topbar control for the two palettes in styles.css. A fixed label plus `aria-pressed` (the standard
 *  toggle pattern): pressed = the dark palette is on. Until the visitor picks one, the page follows the
 *  system and keeps following it; the choice itself is remembered for the next visit. */
export function ThemeToggle() {
  const [chosen, setChosen] = useState<Theme | null>(() => storedTheme());
  const [system, setSystem] = useState<Theme>(() => systemTheme());
  const dark = (chosen ?? system) === "dark";

  // Nothing pinned yet: an OS-level change (or the devtools emulation) re-colours the page live.
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => setSystem(mq.matches ? "dark" : "light");
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);

  // <html data-theme> always mirrors the state: null means "no attribute, follow the system".
  useEffect(() => { applyTheme(chosen); }, [chosen]);

  const next: Theme = dark ? "light" : "dark";
  return (
    <button
      type="button"
      className="icon-btn theme-toggle"
      aria-pressed={dark}
      aria-label="Chế độ tối"
      title={`Chuyển sang giao diện ${next === "dark" ? "tối" : "sáng"}`}
      data-testid="theme-toggle"
      onClick={() => { setChosen(next); rememberTheme(next); }}
    >
      <Icon name={dark ? "moon" : "sun"} size={16} />
    </button>
  );
}
