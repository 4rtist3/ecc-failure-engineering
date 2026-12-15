import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { expect, test } from "vitest";
import { controlsOff, loadFaults, parseProfile, PROFILES_DIR, SAFE_FAULTS, type FaultParams } from "../../src/faults.js";

const shipped = (p: string) => readFileSync(join(PROFILES_DIR, `${p}.yaml`), "utf8");

const FAULTS: Record<string, string> = {
  D_missing_validation: "SEC-C01",
  E_nonce_bias: "SEC-N01",
  F_vulnerable_build: "SEC-F01",
  G_weak_policy: "SEC-V01",
};

test.each(["standard", "fixed", ...Object.keys(FAULTS)])("shipped %s.yaml parses and its disabled_controls are the derived ones", (p) => {
  const f = parseProfile(shipped(p), p as FaultParams["profile"]);
  expect(f.disabled_controls).toEqual([...controlsOff(f)].sort());
  expect(f.profile).toBe(p);
});

test("standard and fixed are the safe build", () => {
  for (const p of ["standard", "fixed"]) {
    const f = parseProfile(shipped(p), p as FaultParams["profile"]);
    expect(f.receiver).toEqual({ validate_point: true });
    expect(f.signer.nonce).toBe("deterministic");
    expect(f.verifier).toEqual({ enforce_low_s: true, check_range: true });
    expect(f.timing.build).toBe("fixed");
    expect(f.disabled_controls).toEqual([]);
  }
});

test("each fault profile disables exactly one control (Proposal 7.8 IDs)", () => {
  for (const [p, control] of Object.entries(FAULTS)) {
    const f = parseProfile(shipped(p), p as FaultParams["profile"]);
    expect(f.disabled_controls).toEqual([control]);
  }
  const e = parseProfile(shipped("E_nonce_bias"), "E_nonce_bias");
  expect(e.signer.nonce).toBe("msb_zero");
  expect(e.disabled_controls).not.toContain("SEC-E01");
  expect(parseProfile(shipped("D_missing_validation"), "D_missing_validation").receiver.validate_point).toBe(false);
  expect(parseProfile(shipped("G_weak_policy"), "G_weak_policy").verifier.enforce_low_s).toBe(false);
  expect(parseProfile(shipped("F_vulnerable_build"), "F_vulnerable_build").timing.build).toBe("vuln");
});

test("there is no vulnerable profile", () => {
  expect(() => loadFaults("vulnerable" as never)).toThrow(/ENOENT/);
});

test("the file cannot lie about which control is off", () => {
  const lying = shipped("D_missing_validation").replace("disabled_controls: [SEC-C01]", "disabled_controls: []");
  expect(() => parseProfile(lying, "D_missing_validation")).toThrow(/do not match the values/);
  const mislabelled = shipped("fixed").replace("enforce_low_s: true", "enforce_low_s: false");
  expect(() => parseProfile(mislabelled, "fixed")).toThrow(/do not match the values/);
});

test("profile name, sections and value domains are validated", () => {
  expect(() => parseProfile(shipped("fixed"), "standard")).toThrow(/loaded as/);
  const base = shipped("standard");
  const mutate = (from: string | RegExp, to: string) => {
    const t = base.replace(from, to);
    expect(t, `mutation ${from} did not apply`).not.toBe(base);
    return t;
  };
  const bad = [
    mutate("profile: standard", "other: 1"),
    mutate("receiver:\n  validate_point: true", "receiver:\n  validate_point: yes"),
    mutate("nonce: deterministic\n  zero_msb_bits: 0", "nonce: deterministic\n  zero_msb_bits: 4"),
    mutate("nonce: deterministic", "nonce: lcg"),
    mutate("build: fixed", "build: fast"),
    mutate("disabled_controls: []", "disabled_controls: SEC-C01"),
    mutate(/verifier:\n(  .*\n)+/, ""),
  ];
  for (const t of bad) expect(() => parseProfile(t, "standard")).toThrow(/deploy\/profiles/);
});

test("missing section is refused, the safe parameters have nothing off", () => {
  expect(() => parseProfile(shipped("standard").replace(/verifier:\n(  .*\n)+/, ""), "standard")).toThrow(/section verifier is missing/);
  expect(controlsOff(SAFE_FAULTS).size).toBe(0);
});

test("loadFaults reads PROFILES_DIR (used by tests and alternative deployments)", () => {
  const dir = mkdtempSync(join(tmpdir(), "ecclab-profiles-"));
  writeFileSync(join(dir, "standard.yaml"), shipped("fixed").replace("profile: fixed", "profile: standard"));
  expect(loadFaults("standard", dir)).toEqual({ ...loadFaults("fixed"), profile: "standard" });
  expect(() => loadFaults("vulnerable" as never, dir)).toThrow(/ENOENT/);
});
