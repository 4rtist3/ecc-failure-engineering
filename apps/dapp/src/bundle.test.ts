import { existsSync, readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * L11: `ANVIL_DEV_SECRET` used to be a top-level const of wagmi.ts, so Rollup put it in the entry
 * chunk every visitor downloads. It now lives in ./anvilDevKey.ts and is pulled in with a dynamic
 * import, which makes it a separate chunk fetched only when the DEV wallet signs locally.
 */
const SECRET = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const src = (name: string) => readFileSync(new URL(`./${name}`, import.meta.url), "utf8");
const distDir = new URL("../dist/", import.meta.url);
const assetsDir = new URL("assets/", distDir);
const distBuilt = existsSync(distDir);

describe("L11: the anvil dev key is a lazy chunk, not part of the app bundle", () => {
  it("wagmi.ts carries no key and reaches it only through a dynamic import", () => {
    const wagmi = src("wagmi.ts");
    expect(wagmi).not.toContain(SECRET);
    expect(wagmi).toMatch(/await import\("\.\/anvilDevKey\.js"\)/);
    expect(src("anvilDevKey.ts")).toContain(SECRET);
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
