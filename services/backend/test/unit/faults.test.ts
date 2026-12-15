import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { expect, test } from "vitest";
import { controlsOff, loadFaults, parseProfile, PROFILES_DIR, SAFE_FAULTS, type FaultParams } from "../../src/faults.js";

const shipped = (p: string) => readFileSync(join(PROFILES_DIR, `${p}.yaml`), "utf8");

test.each(["standard", "vulnerable", "fixed"])("shipped %s.yaml parses and its disabled_controls are the derived ones", (p) => {
  const f = parseProfile(shipped(p), p as FaultParams["profile"]);
  expect(f.disabled_controls).toEqual([...controlsOff(f)].sort());
  expect(f.profile).toBe(p);
});

test("standard and fixed are the safe build; vulnerable switches exactly four controls off", () => {
  for (const p of ["standard", "fixed"]) {
    const f = parseProfile(shipped(p), p as FaultParams["profile"]);
    expect(f.receiver).toEqual({ validate_point: true });
    expect(f.signer.nonce).toBe("deterministic");
    expect(f.verifier).toEqual({ enforce_low_s: true, check_range: true });
    expect(f.timing.build).toBe("fixed");
    expect(f.disabled_controls).toEqual([]);
  }
  const v = parseProfile(shipped("vulnerable"), "vulnerable");
  expect(v.disabled_controls).toEqual(["SEC-C01", "SEC-E01", "SEC-F01", "SEC-L01"]);
  expect(v.receiver.validate_point).toBe(false);
  expect(v.signer.nonce).toBe("msb_zero");
  expect(v.verifier.enforce_low_s).toBe(false);
  expect(v.timing.build).toBe("vuln");
});

test("the file cannot lie about which control is off", () => {
  const lying = shipped("vulnerable").replace("disabled_controls: [SEC-C01, SEC-E01, SEC-L01, SEC-F01]", "disabled_controls: [SEC-C01]");
  expect(() => parseProfile(lying, "vulnerable")).toThrow(/do not match the values/);
  const mislabelled = shipped("fixed").replace("profile: fixed", "profile: fixed").replace("enforce_low_s: true", "enforce_low_s: false");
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
  expect(() => loadFaults("vulnerable", dir)).toThrow(/ENOENT/);
});
