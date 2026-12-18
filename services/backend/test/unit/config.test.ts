import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { expect, test } from "vitest";
import { loadConfig, REPO_ROOT, type Profile } from "../../src/config.js";

const manifest = {
  chainId: 31337, router: "0x1", pool: "0x2", faucet: "0x3",
  tokenA: { address: "0xa", symbol: "LBA", decimals: 18 }, tokenB: { address: "0xb", symbol: "LBB", decimals: 6 },
};

function load(profile: string | undefined, extra: NodeJS.ProcessEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ecclab-cfg-"));
  writeFileSync(join(dir, "m.json"), JSON.stringify(manifest));
  const env: NodeJS.ProcessEnv = { DEPLOYMENT_MANIFEST: join(dir, "m.json"), ...extra };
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

// L3: two profiles must never share a secrets directory (scripts/ops/seed-secrets.sh writes
// runtime/secrets/<profile>/{receiver,jwt,relayer.key}; a shared dir would leak one profile's
// receiver/JWT/gas keys into another profile's deployment).
test("secretsDir defaults to the profile's own directory", () => {
  for (const p of ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"]) {
    expect(load(p).secretsDir).toBe(join(REPO_ROOT, "runtime", "secrets", p));
  }
  expect(load(undefined).secretsDir).toBe(join(REPO_ROOT, "runtime", "secrets", "standard"));
  expect(load("fixed").secretsDir).not.toBe(load("standard").secretsDir);
});

test("SECRETS_DIR still overrides the profile default (compose mounts /secrets)", () => {
  expect(load("G_weak_policy", { SECRETS_DIR: "/secrets" }).secretsDir).toBe("/secrets");
  expect(load("G_weak_policy", { SECRETS_DIR: "" }).secretsDir).toBe(join(REPO_ROOT, "runtime", "secrets", "G_weak_policy"));
});
