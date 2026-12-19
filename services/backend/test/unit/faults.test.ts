import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { hashTypedData, parseSignature, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, test } from "vitest";
import { SECP256K1_N, recoverWithPolicy } from "@ecclab/crypto-vectors/policy";
import { signerPolicyOf } from "@ecclab/crypto-vectors/signer";
import { controlsOff, jwtCanonicalSignature, loadFaults, parseProfile, PROFILES_DIR, SAFE_FAULTS, verifierPolicy, type FaultParams } from "../../src/faults.js";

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

test("SEC-V01 is ONE control over two enforcement points: order signature policy and JWT canonical-signature policy", () => {
  for (const p of ["standard", "fixed"]) {
    const f = parseProfile(shipped(p), p as FaultParams["profile"]);
    expect(verifierPolicy(f)).toEqual({ orderLowS: true, orderRange: true, jwtCanonical: true });
    expect(jwtCanonicalSignature(f)).toBe(true);
  }
  const g = parseProfile(shipped("G_weak_policy"), "G_weak_policy");
  expect(g.disabled_controls).toEqual(["SEC-V01"]);
  const pol = verifierPolicy(g);
  expect(pol.orderLowS).toBe(false); // order verifier loosened...
  expect(pol.jwtCanonical).toBe(false); // ...by the same flag that loosens the JWT verifier
  expect(jwtCanonicalSignature(g)).toBe(false);
  // Flipping that single verifier flag is what moves BOTH enforcement points and nothing else.
  const strict = { ...g, verifier: { ...g.verifier, enforce_low_s: true, check_range: true } };
  expect(controlsOff(strict).size).toBe(0);
  expect(verifierPolicy(strict).jwtCanonical).toBe(true);
  // No other profile weakens either verifier point.
  for (const p of ["D_missing_validation", "E_nonce_bias", "F_vulnerable_build"]) {
    const f = parseProfile(shipped(p), p as FaultParams["profile"]);
    expect(verifierPolicy(f).jwtCanonical && verifierPolicy(f).orderLowS).toBe(true);
  }
});

// anvil dev account #1 — the lab wallet's key (public by construction).
const acct = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const typedData = {
  domain: { name: "ECCLabSwapRouter", version: "1", chainId: 31337, verifyingContract: "0x0000000000000000000000000000000000000042" },
  types: { SwapOrder: [{ name: "owner", type: "address" }, { name: "nonce", type: "uint256" }] },
  primaryType: "SwapOrder",
  message: { owner: acct.address, nonce: 1n },
} as const;
const digest = hashTypedData(typedData);
/** High-s twin of a valid low-s signature: (r, n − s, v flipped). */
const highSTwin = (sig: Hex): Hex => {
  const { r, s, v } = parseSignature(sig);
  return `0x${BigInt(r).toString(16).padStart(64, "0")}${(SECP256K1_N - BigInt(s)).toString(16).padStart(64, "0")}${(v === 27n ? 28 : 27).toString(16)}` as Hex;
};

test("no profile can declare a control off that the code still enforces", async () => {
  // The two knobs that used to be able to lie: the range check (enforced by the recovery routine
  // whatever the profile says) and a zero-bit bias (signed deterministically). Both lying profiles
  // below used to parse cleanly — values and disabled_controls agreed, the code disagreed.
  const rangeLie = shipped("fixed").replace("check_range: true", "check_range: false").replace("disabled_controls: []", "disabled_controls: [SEC-V01]");
  expect(() => parseProfile(rangeLie, "fixed")).toThrow(/check_range cannot be false/);
  const nonceLie = shipped("E_nonce_bias").replace("zero_msb_bits: 8", "zero_msb_bits: 0");
  expect(() => parseProfile(nonceLie, "E_nonce_bias")).toThrow(/zero_msb_bits >= 1/);
  // A verifier section whose only "off" knob is check_range switches nothing off...
  expect(controlsOff({ ...SAFE_FAULTS, verifier: { enforce_low_s: true, check_range: false } }).size).toBe(0);
  // ...and the library refuses that claim instead of ignoring it.
  const sig = await acct.signTypedData(typedData);
  await expect(recoverWithPolicy(digest, sig, { enforce_low_s: false, check_range: false })).rejects.toThrow(/check_range cannot be disabled/);

  const zeroR = `0x${"00".repeat(32)}${sig.slice(66)}` as Hex;
  for (const p of ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"] as const) {
    const f = parseProfile(shipped(p), p);
    // SEC-V01: the high-s twin passes the order verifier exactly when the profile declares SEC-V01 off.
    const highSAccepted = await recoverWithPolicy(digest, highSTwin(sig), f.verifier).then(() => true, () => false);
    expect(highSAccepted, p).toBe(f.disabled_controls.includes("SEC-V01"));
    // ...and the range check holds under EVERY profile, whatever it declares.
    await expect(recoverWithPolicy(digest, zeroR, f.verifier), p).rejects.toThrow();
    // SEC-N01: the policy the lab wallet derives from the published /config body is the profile's own
    // (no silent downgrade to deterministic).
    const policy = signerPolicyOf({ signer: f.signer });
    expect(policy, p).toEqual({ nonce: f.signer.nonce, zero_msb_bits: f.signer.zero_msb_bits });
    expect(policy.nonce !== "deterministic", p).toBe(f.disabled_controls.includes("SEC-N01"));
  }
});
