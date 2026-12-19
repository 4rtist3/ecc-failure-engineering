import { readFileSync } from "node:fs";
import { join } from "node:path";

export type Profile = "standard" | "fixed" | "D_missing_validation" | "E_nonce_bias" | "F_vulnerable_build" | "G_weak_policy";

/**
 * Fault parameters of the deployed profile — the SAME file the lab reads
 * (deploy/profiles/<profile>.yaml, see lab/common/faults.py). This is the one switch the operator
 * edits when building the environment; nothing in the API or the DApp can change it at runtime.
 *
 * The backend only honours the sections it owns: `receiver` (ECDH point validation) and `verifier`
 * (order signature policy). `signer` and `timing` are published through /config for the lab wallet
 * and the lab runner, and are validated here so the file can never lie about which control is off.
 */
export type NonceMode = "deterministic" | "msb_zero";
export type TimingBuild = "vuln" | "fixed";

export interface ReceiverFault { validate_point: boolean }
export interface SignerFault { nonce: NonceMode; zero_msb_bits: number; curve: string; samples: number }
/** `check_range` is always true in a loaded profile: the recovery routine enforces the range itself. */
export interface VerifierFault { enforce_low_s: boolean; check_range: boolean }
export interface TimingFault { build: TimingBuild }

export interface FaultParams {
  profile: Profile;
  receiver: ReceiverFault;
  signer: SignerFault;
  verifier: VerifierFault;
  timing: TimingFault;
  disabled_controls: string[];
}

export const PROFILES_DIR = join(import.meta.dirname, "..", "..", "..", "deploy", "profiles");
const NONCES: NonceMode[] = ["deterministic", "msb_zero"];
const BUILDS: TimingBuild[] = ["vuln", "fixed"];

/** Controls that these values switch OFF — derived from the values, never trusted from the file. */
export function controlsOff(f: Omit<FaultParams, "disabled_controls" | "profile">): Set<string> {
  const off = new Set<string>();
  if (!f.receiver.validate_point) off.add("SEC-C01");
  if (f.signer.nonce !== "deterministic") off.add("SEC-N01");
  // SEC-V01 follows `enforce_low_s` ONLY. `check_range` cannot switch anything off: the signature
  // recovery routine rejects r, s ∉ [1, n−1] unconditionally (recoverWithPolicy refuses a policy
  // that claims otherwise), so deriving "off" from it would let a profile claim a control the code
  // still enforces. parseProfile refuses `check_range: false` outright for the same reason.
  if (!f.verifier.enforce_low_s) off.add("SEC-V01");
  if (f.timing.build !== "fixed") off.add("SEC-F01");
  return off;
}

/** The shipped (safe) parameters: every control on. */
export const SAFE_FAULTS: FaultParams = {
  profile: "standard",
  receiver: { validate_point: true },
  signer: { nonce: "deterministic", zero_msb_bits: 0, curve: "toy32", samples: 6 },
  verifier: { enforce_low_s: true, check_range: true },
  timing: { build: "fixed" },
  disabled_controls: [],
};

type Scalar = boolean | number | string | string[];
type Section = Record<string, Scalar>;

/** Minimal reader for the profile schema (two-level mapping, scalars, one inline list, `#` comments). */
export function parseProfileYaml(text: string): Record<string, Scalar | Section> {
  const out: Record<string, Scalar | Section> = {};
  const strip = (l: string) => l.replace(/(^|\s)#.*$/, "").trimEnd();
  let section: Section | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = strip(raw);
    if (!line.trim()) continue;
    const m = /^( {0,2})([A-Za-z_][A-Za-z0-9_]*):(?:\s+(.*))?$/.exec(line);
    if (!m) throw new Error(`deploy/profiles: cannot read line ${JSON.stringify(raw.trim())}`);
    const [, indent, key, rest] = m;
    if (indent === "") {
      if (rest === undefined) {
        section = {};
        out[key] = section;
      } else {
        section = null;
        out[key] = scalar(rest);
      }
    } else {
      if (!section) throw new Error(`deploy/profiles: key ${key} outside a section`);
      section[key] = scalar(rest ?? "");
    }
  }
  return out;
}

function scalar(s: string): Scalar {
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^\[.*\]$/.test(s)) {
    const inner = s.slice(1, -1).trim();
    return inner ? inner.split(",").map((x) => x.trim()) : [];
  }
  return s;
}

function bool(sec: Section, key: string, where: string): boolean {
  const v = sec[key];
  if (typeof v !== "boolean") throw new Error(`deploy/profiles: ${where}.${key} must be true/false`);
  return v;
}
function int(sec: Section, key: string, where: string): number {
  const v = sec[key];
  if (typeof v !== "number" || !Number.isInteger(v)) throw new Error(`deploy/profiles: ${where}.${key} must be an integer`);
  return v;
}
const section = (doc: Record<string, Scalar | Section>, name: string): Section => {
  const s = doc[name];
  if (!s || typeof s === "boolean" || typeof s === "number" || typeof s === "string" || Array.isArray(s)) {
    throw new Error(`deploy/profiles: section ${name} is missing`);
  }
  return s;
};

export function parseProfile(text: string, name: Profile): FaultParams {
  const doc = parseProfileYaml(text);
  if (doc.profile !== name) throw new Error(`deploy/profiles: file says ${JSON.stringify(doc.profile)} but is loaded as ${JSON.stringify(name)}`);
  const receiver = section(doc, "receiver"), signer = section(doc, "signer");
  const verifier = section(doc, "verifier"), timing = section(doc, "timing");
  const nonce = signer.nonce;
  if (typeof nonce !== "string" || !NONCES.includes(nonce as NonceMode)) throw new Error(`deploy/profiles: signer.nonce must be one of ${NONCES}`);
  const zero = int(signer, "zero_msb_bits", "signer");
  if (nonce === "deterministic" && zero !== 0) throw new Error("deploy/profiles: a deterministic nonce cannot declare zero_msb_bits > 0");
  if (!(zero >= 0 && zero <= 32)) throw new Error("deploy/profiles: signer.zero_msb_bits must be in [0, 32]");
  // SEC-N01 off must be a real bias: with 0 bits the lab wallet would sign deterministically
  // (signerPolicyOf refuses that combination too) while the profile still declares the control off.
  if (nonce === "msb_zero" && zero < 1) throw new Error("deploy/profiles: signer.nonce msb_zero needs zero_msb_bits >= 1");
  const samples = int(signer, "samples", "signer");
  const curve = signer.curve;
  if (samples <= 0 || typeof curve !== "string" || !curve) throw new Error("deploy/profiles: signer.samples > 0 and signer.curve are required");
  const build = timing.build;
  if (typeof build !== "string" || !BUILDS.includes(build as TimingBuild)) throw new Error(`deploy/profiles: timing.build must be one of ${BUILDS}`);
  const declared = doc.disabled_controls;
  if (!Array.isArray(declared) || !declared.every((c) => typeof c === "string")) {
    throw new Error("deploy/profiles: disabled_controls must be a list of control IDs");
  }
  const verifierFault = {
    enforce_low_s: bool(verifier, "enforce_low_s", "verifier"),
    check_range: bool(verifier, "check_range", "verifier"),
  };
  // SEC-V01: the range check cannot be switched off — the recovery routine rejects r, s ∉ [1, n−1]
  // unconditionally (recoverWithPolicy refuses such a policy), so a profile declaring it off would
  // claim a control the code still enforces. Refuse the profile instead of publishing the lie.
  if (!verifierFault.check_range) {
    throw new Error("deploy/profiles: verifier.check_range cannot be false — the signature recovery routine rejects out-of-range r/s unconditionally");
  }
  const f: FaultParams = {
    profile: name,
    receiver: { validate_point: bool(receiver, "validate_point", "receiver") },
    signer: { nonce: nonce as NonceMode, zero_msb_bits: zero, curve, samples },
    verifier: verifierFault,
    timing: { build: build as TimingBuild },
    disabled_controls: [...new Set(declared)].sort(),
  };
  const derived = [...controlsOff(f)].sort();
  if (JSON.stringify(f.disabled_controls) !== JSON.stringify(derived)) {
    throw new Error(`deploy/profiles: disabled_controls ${JSON.stringify(f.disabled_controls)} do not match the values (derived: ${JSON.stringify(derived)})`);
  }
  return f;
}

export function loadFaults(profile: Profile, dir: string = process.env.PROFILES_DIR ?? PROFILES_DIR): FaultParams {
  return parseProfile(readFileSync(join(dir, `${profile}.yaml`), "utf8"), profile);
}

/**
 * SEC-V01 (verifier policy) is ONE control with two enforcement points, both driven by the same
 * `verifier.*` section: the order-signature verifier (low-s + range) and the JWT ES256 verifier
 * (canonical signature). No separate control ID exists for JWT (R4).
 *
 * `orderRange` is true for every loaded profile — the range check cannot be switched off (see
 * controlsOff), so it can never report a control as off that the code still enforces.
 */
export interface VerifierPolicy { orderLowS: boolean; orderRange: boolean; jwtCanonical: boolean }
export const verifierPolicy = (f: Pick<FaultParams, "verifier">): VerifierPolicy => ({
  orderLowS: f.verifier.enforce_low_s,
  orderRange: f.verifier.check_range,
  jwtCanonical: f.verifier.enforce_low_s,
});

/** JWT enforcement point of SEC-V01: enforce_low_s=false (G_weak_policy) accepts high-s ES256 signatures. */
export const jwtCanonicalSignature = (f: FaultParams): boolean => verifierPolicy(f).jwtCanonical;
