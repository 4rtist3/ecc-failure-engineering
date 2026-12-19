import { recoverAddress, type Address, type Hex } from "viem";
import { recoverStrict } from "./strict.js";

/** secp256k1 group order n and n/2 — the same constants recoverStrict enforces. */
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const HALF_N = SECP256K1_N >> 1n;

/** Signature policy of a verifier — exactly the knobs a deployment profile can switch (SEC-V01). */
export interface VerifierPolicy {
  /** Reject s > n/2 (EIP-2): off → a signature and its high-s twin are both accepted. */
  enforce_low_s: boolean;
  /**
   * Reject r, s ∉ [1, n−1]. This knob CANNOT be switched off: the recovery primitive validates the
   * scalars itself, so `false` would only claim a control the code still enforces — recoverWithPolicy
   * refuses such a policy instead of ignoring the knob.
   */
  check_range: boolean;
}

/**
 * secp256k1 recovery of an EIP-712 digest under a signature policy (SEC-V01).
 *
 * With every control on this IS recoverStrict (it calls it). Switching `enforce_low_s` off removes
 * exactly that one check and nothing else — the lax combination exists so a deployed profile
 * can exhibit the fault; never import them for verification you rely on. The v ∈ {27, 28} check
 * is never dropped: the relayer needs it to build calldata.
 *
 * `check_range: false` is REFUSED, never honoured: recoverAddress() (viem → noble) rejects
 * r, s ∉ [1, n−1] on its own ("expected valid r: 1 <= n < …"), so a policy that declared the range
 * check off would be a lie about what the code enforces. A deployment profile that sets
 * `verifier.check_range: false` is refused at load time for the same reason
 * (services/backend/src/faults.ts).
 */
export async function recoverWithPolicy(digest: Hex, signature: Hex, policy: VerifierPolicy): Promise<Address> {
  if (!policy.check_range) {
    throw new Error("check_range cannot be disabled: the recovery routine always rejects r, s outside [1, n-1]");
  }
  if (policy.enforce_low_s) return recoverStrict(digest, signature);
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("signature must be 65 bytes");
  const v = parseInt(signature.slice(130, 132), 16);
  if (v !== 27 && v !== 28) throw new Error("invalid v");
  const r = BigInt(`0x${signature.slice(2, 66)}`);
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  if (r === 0n || s === 0n || r >= SECP256K1_N || s >= SECP256K1_N) throw new Error("signature out of range");
  return recoverAddress({ hash: digest, signature });
}
