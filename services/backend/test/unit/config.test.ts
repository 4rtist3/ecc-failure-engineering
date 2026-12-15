import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { expect, test } from "vitest";
import { loadConfig, type Profile } from "../../src/config.js";

const manifest = {
  chainId: 31337, router: "0x1", pool: "0x2", faucet: "0x3",
  tokenA: { address: "0xa", symbol: "LBA", decimals: 18 }, tokenB: { address: "0xb", symbol: "LBB", decimals: 6 },
};

function load(profile: string | undefined) {
  const dir = mkdtempSync(join(tmpdir(), "ecclab-cfg-"));
  writeFileSync(join(dir, "m.json"), JSON.stringify(manifest));
  const env: NodeJS.ProcessEnv = { DEPLOYMENT_MANIFEST: join(dir, "m.json") };
  if (profile !== undefined) env.SWAP_PROFILE = profile;
  return loadConfig(env);
}

test("profile defaults to standard and is returned by config", () => {
  expect(load(undefined).profile).toBe("standard");
});

test.each(["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"])("profile %s is accepted", (p) => {
  expect(load(p).profile).toBe(p as Profile);
});

test.each(["", "VULNERABLE", "std", "vulnerable "])("unknown profile %j is rejected at startup", (p) => {
  expect(() => load(p)).toThrow(/SWAP_PROFILE/);
});
