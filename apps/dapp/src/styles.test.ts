import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * The promises styles.css makes in its own header, checked against the file itself:
 *  - every colour that carries SMALL TEXT is ≥ 4.5:1 on the surface it is drawn on (WCAG AA);
 *  - the dark palette is declared twice (system preference + explicit choice) and the two copies match.
 * Plus the invariants the markup and the theme module rely on: text never uses the vivid fills directly
 * (the `*-text` twins do that), the sheet never reaches the network, one reduced-motion switch covers
 * every moving part, and the narrow layout prints the `data-label` each table cell now carries.
 */
const css = readFileSync(new URL("./styles.css", import.meta.url), "utf8");
const sheet = css.replace(/\/\*[\s\S]*?\*\//g, "");

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function declarations(body: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of body.split(";")) {
    const i = part.indexOf(":");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** Declarations of the first rule whose selector list starts with `selector` (leaf rules only). */
function rule(selector: string): Record<string, string> {
  const re = new RegExp(`(?:^|[{};,])\\s*${escapeRe(selector)}\\s*(?:,[^{}]*)?\\{([^{}]*)\\}`, "m");
  const m = re.exec(sheet);
  if (!m) throw new Error(`styles.css: no rule for "${selector}"`);
  return declarations(m[1]);
}

function braceBody(open: number): string {
  let depth = 0;
  for (let i = open; i < sheet.length; i++) {
    if (sheet[i] === "{") depth++;
    else if (sheet[i] === "}") {
      depth--;
      if (depth === 0) return sheet.slice(open + 1, i);
    }
  }
  throw new Error("styles.css: unterminated block");
}

/** The body of the rule a marker introduces; inside a media query that is its first inner rule. */
function blockBody(marker: string, inner = ""): string {
  let from = 0;
  for (;;) {
    const at = sheet.indexOf(marker, from);
    if (at < 0) throw new Error(`styles.css: no block after "${marker}"`);
    let open = sheet.indexOf("{", at + marker.length);
    let head = sheet.slice(at, open);
    if (head.trim().startsWith("@media")) {
      const next = sheet.indexOf("{", open + 1);
      head = sheet.slice(open + 1, next);
      open = next;
    }
    if (!inner || head.includes(inner)) return braceBody(open);
    from = at + marker.length;
  }
}

/** The whole body of a wrapper block (a media query), inner rules included. */
function wrapperBody(marker: string): string {
  const at = sheet.indexOf(marker);
  if (at < 0) throw new Error(`styles.css: no block after "${marker}"`);
  return braceBody(sheet.indexOf("{", at + marker.length));
}

const HEX = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;

function rgb(hex: string): [number, number, number] {
  const m = HEX.exec(hex.trim());
  if (!m) throw new Error(`styles.css: not a #rgb / #rrggbb colour: ${hex}`);
  const h = m[1].length === 3 ? m[1].replace(/./g, (c) => c + c) : m[1];
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number];
}

function luminance(hex: string): number {
  const [r, g, b] = rgb(hex).map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** `fg` painted with `alpha` over an opaque `bg` (the hero's rgba whites). */
function over(fg: string, alpha: number, bg: string): string {
  const f = rgb(fg), b = rgb(bg);
  return `#${f.map((v, i) => Math.round(v * alpha + b[i] * (1 - alpha)).toString(16).padStart(2, "0")).join("")}`;
}

function rgba(value: string): { color: string; alpha: number } {
  const m = /^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)$/.exec(value.trim());
  if (!m) throw new Error(`styles.css: not an rgba() colour: ${value}`);
  return {
    color: `#${[m[1], m[2], m[3]].map((v) => Number(v).toString(16).padStart(2, "0")).join("")}`,
    alpha: Number(m[4]),
  };
}

/** `var(--token)` → the token's value in this palette; anything else is returned unchanged. */
function resolve(value: string, tokens: Record<string, string>): string {
  const m = /^var\((--[a-z0-9-]+)\)$/i.exec(value.trim());
  return m ? tokens[m[1]] : value.trim();
}

const light = declarations(blockBody(":root"));
const dark = declarations(blockBody(':root[data-theme="dark"]'));

/** [text token, surface token] — every combination the design system draws small text with. */
const SMALL_TEXT: [string, string][] = [
  ["--muted", "--bg"], ["--muted", "--panel"], ["--muted", "--panel-2"],
  ["--ink-2", "--panel"], ["--ink-2", "--panel-2"],
  ["--accent", "--panel"], ["--accent", "--bg"], ["--accent", "--panel-2"], ["--accent", "--brand-soft"],
  ["--accent-2", "--panel"], ["--accent-2", "--panel-2"],
  ["--up-text", "--panel"], ["--up-text", "--up-soft"], ["--up-text", "--panel-2"],
  ["--ok-text", "--panel"], ["--ok-text", "--ok-soft"],
  ["--down-text", "--panel"], ["--down-text", "--down-soft"], ["--down-text", "--panel-2"],
  ["--bad-text", "--panel"], ["--bad-text", "--bad-soft"],
  ["--pending-text", "--panel"], ["--pending-text", "--pending-soft"],
  ["--nav-muted", "--nav"], ["--nav-ink", "--nav"],
  ["--brand-ink", "--brand"], ["--brand-ink", "--up"], ["--brand-ink", "--down"], ["--brand-ink", "--pending"],
  ["--accent-ink", "--accent-2"],
];

describe("styles.css — small text stays readable in both palettes", () => {
  it("every text/surface pair reaches 4.5:1 (AA for 12–14px text)", () => {
    for (const [palette, tokens] of [["light", light], ["dark", dark]] as const) {
      for (const [fg, bg] of SMALL_TEXT) {
        expect(contrast(tokens[fg], tokens[bg]), `${palette}: ${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("the focus ring is visible on every surface (≥ 3:1, non-text contrast)", () => {
    for (const [palette, tokens] of [["light", light], ["dark", dark]] as const) {
      for (const bg of ["--bg", "--panel", "--nav"]) {
        expect(contrast(tokens["--focus-ring"], tokens[bg]), `${palette}: ring on ${bg}`).toBeGreaterThanOrEqual(3);
      }
    }
  });

  it("the hero keeps its own fixed colours readable, translucent whites included", () => {
    const hero = rule(".hero");
    const heroBg = hero.background;
    expect(contrast(hero.color, heroBg)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(resolve(rule(".hero .eyebrow").color, light), heroBg)).toBeGreaterThanOrEqual(4.5);
    const para = rgba(rule(".hero > p").color);
    expect(contrast(over(para.color, para.alpha, heroBg), heroBg)).toBeGreaterThanOrEqual(4.5);
    const loop = rgba(rule(".loop-step").background);
    const loopBg = over(loop.color, loop.alpha, heroBg);
    const loopInk = rgba(rule(".loop-step span").color);
    expect(contrast(over(loopInk.color, loopInk.alpha, loopBg), loopBg)).toBeGreaterThanOrEqual(4.5);
  });

  it("a track badge stays readable on every stop of its gradient", () => {
    for (const t of ["E", "F", "G"]) {
      const r = rule(`.track-letter.t-${t}`);
      const stops = r.background.match(/#[0-9a-f]{6}/gi) ?? [];
      expect(stops.length, `track ${t} gradient`).toBeGreaterThanOrEqual(2);
      for (const stop of stops) expect(contrast(r.color, stop), `track ${t} on ${stop}`).toBeGreaterThanOrEqual(4.5);
    }
    const base = rule(".track-letter");
    for (const stop of resolve(base.background, light).match(/#[0-9a-f]{6}/gi) ?? []) {
      expect(contrast(resolve(base.color, light), stop), `default badge on ${stop}`).toBeGreaterThanOrEqual(4.5);
    }
  });
});

describe("styles.css — the palette and its text-safe twins", () => {
  it("declares the dark palette twice (system + explicit choice) and the two copies match", () => {
    const media = declarations(blockBody("@media (prefers-color-scheme: dark)", ':root:not([data-theme="light"])'));
    expect(Object.keys(media).length).toBeGreaterThan(20);
    expect(media).toEqual(dark);
    // the explicit block must come last, so it wins when the system preference and the choice disagree
    expect(sheet.indexOf(':root[data-theme="dark"]')).toBeGreaterThan(sheet.indexOf("@media (prefers-color-scheme: dark)"));
  });

  it("gives every semantic colour a text-safe twin and never paints text with the vivid fill", () => {
    for (const name of ["up", "ok", "down", "bad", "pending"]) {
      expect(light[`--${name}-text`], `light --${name}-text`).toMatch(HEX);
      expect(dark[`--${name}-text`], `dark --${name}-text`).toMatch(HEX);
    }
    const offenders: string[] = [];
    for (const m of sheet.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      for (const part of m[2].split(";")) {
        const i = part.indexOf(":");
        if (i < 0) continue;
        const prop = part.slice(0, i).trim();
        const value = part.slice(i + 1).trim();
        if (prop === "color" && /^var\(--(up|down|ok|bad|pending)\)$/.test(value)) offenders.push(`${m[1].trim()} { color: ${value} }`);
      }
    }
    expect(offenders).toEqual([]);
    expect(rule(".ok").color).toBe("var(--ok-text)");
    expect(rule(".up").color).toBe("var(--up-text) !important");
    expect(rule(".down").color).toBe("var(--down-text) !important");
    expect(rule(".alert").color).toBe("var(--down-text)");
    expect(rule(".badge-ok").color).toBe("var(--ok-text)");
    expect(rule(".badge-pending").color).toBe("var(--pending-text)");
    expect(rule(".badge-bad").color).toBe("var(--down-text)");
    expect(rule(".profile-fixed").color).toBe("var(--up-text)");
  });
});

describe("styles.css — self-contained, calm, and usable without a mouse", () => {
  it("never reaches the network: no url(), @import, @font-face or absolute URL", () => {
    expect(sheet).not.toMatch(/url\(/i);
    expect(sheet).not.toMatch(/@import/i);
    expect(sheet).not.toMatch(/@font-face/i);
    expect(sheet).not.toMatch(/https?:\/\//i);
  });

  it("has exactly one reduced-motion switch, and it stops every animation and transition", () => {
    expect(sheet.match(/@media \(prefers-reduced-motion: reduce\)/g) ?? []).toHaveLength(1);
    const body = blockBody("@media (prefers-reduced-motion: reduce)");
    expect(body).toMatch(/animation:\s*none\s*!important/);
    expect(body).toMatch(/transition:\s*none\s*!important/);
  });

  it("keeps the skip link out of sight until it takes the focus", () => {
    expect(rule(".skip-link").position).toBe("absolute");
    expect(rule(".skip-link").transform).toBe("translateY(-250%)");
    expect(rule(".skip-link:focus").transform).toBe("none");
  });

  it("draws one focus ring for every control", () => {
    const ring = rule(":where(a, button, input, select, textarea, summary, [tabindex]):focus-visible");
    expect(ring.outline).toBe("2px solid var(--focus-ring)");
    expect(ring["outline-offset"]).toBe("2px");
  });

  it("turns a wide table into one labelled card per row on a narrow screen", () => {
    const narrow = wrapperBody("@media (max-width: 640px)");
    expect(narrow).toMatch(/\.table\.cards,\s*\.table\.cards tbody,\s*\.table\.cards tr,\s*\.table\.cards td\s*\{\s*display:\s*block/);
    expect(narrow).toMatch(/\.table\.cards thead\s*\{[^}]*clip-path:\s*inset\(50%\)/);
    expect(narrow).toMatch(/\.table\.cards td::before\s*\{[^}]*content:\s*attr\(data-label\)/);
    expect(narrow).toMatch(/\.table\.cards td:not\(\[data-label\]\)::before\s*\{\s*content:\s*none/);
  });
});
