import { existsSync, readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * L11: `ANVIL_DEV_SECRET` used to be a top-level const of wagmi.ts, so Rollup put it in the entry
 * chunk every visitor downloads. It now lives in ./anvilDevKey.ts and is pulled in with a dynamic
 * import, which makes it a separate chunk fetched only when the DEV wallet signs locally.
 */
const SECRET = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const srcDir = new URL("./", import.meta.url);
const src = (name: string) => readFileSync(new URL(name, srcDir), "utf8");
const distDir = new URL("../dist/", import.meta.url);
const assetsDir = new URL("assets/", distDir);
const distBuilt = existsSync(distDir);

/** Every .ts/.tsx file under src/, as a path relative to src. */
function sourceFiles(dir: URL = srcDir, prefix = ""): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? sourceFiles(new URL(`${e.name}/`, dir), `${prefix}${e.name}/`)
      : /\.tsx?$/.test(e.name) ? [`${prefix}${e.name}`] : []);
}

/** A static `import … from "./anvilDevKey.js"` / `export … from …` / `require(…)` — NOT `await import("…")`. */
const STATIC_IMPORT = /^[ \t]*(?:import|export)[ \t][^\n]*anvilDevKey\.js["']/m;
const STATIC_REQUIRE = /\brequire\(\s*["'][^"']*anvilDevKey\.js["']\s*\)/;

describe("L11: the anvil dev key is a lazy chunk, not part of the app bundle", () => {
  it("wagmi.ts carries no key and reaches it only through a dynamic import", () => {
    const wagmi = src("wagmi.ts");
    expect(wagmi).not.toContain(SECRET);
    expect(wagmi).toMatch(/await import\("\.\/anvilDevKey\.js"\)/);
    expect(src("anvilDevKey.ts")).toContain(SECRET);
  });

  // 14B-120: wagmi.test.ts used to be the one file that imported the key module statically; a test file pulled
  // into any other entry would then carry the key into that chunk. The key module may only ever be reached
  // through a dynamic import — from production code AND from tests.
  it("14B-120: no source file imports the dev-key module statically", () => {
    const offenders = sourceFiles()
      .filter((f) => f !== "bundle.test.ts") // this file only spells the pattern out
      .filter((f) => STATIC_IMPORT.test(src(f)) || STATIC_REQUIRE.test(src(f)));
    expect(offenders).toEqual([]);
    // …and the lazy edge that is allowed still exists.
    expect(sourceFiles().filter((f) => /await import\("\.\/anvilDevKey\.js"\)/.test(src(f)))).toContain("wagmi.ts");
  });

  // Needs `pnpm --filter @ecclab/dapp build` first; skipped on a clean checkout (CI does not build).
  it.runIf(distBuilt)("the built entry chunk does not contain the key", () => {
    const html = readFileSync(new URL("index.html", distDir), "utf8");
    const entry = /<script[^>]+src="[^"]*\/assets\/([^"]+\.js)"/.exec(html)?.[1];
    expect(entry, "index.html must reference a built entry chunk").toBeTruthy();
    const chunks = readdirSync(assetsDir).filter((f) => f.endsWith(".js"));
    const withKey = chunks.filter((f) => readFileSync(new URL(f, assetsDir), "utf8").includes(SECRET));
    expect(chunks).toContain(entry);
    expect(withKey).not.toContain(entry); // what every visitor downloads stays clean
    expect(withKey).toHaveLength(1); // exactly one lazy chunk carries it
  });
});
