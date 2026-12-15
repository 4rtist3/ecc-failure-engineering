import { recoverAddress, type Address, type Hex } from "viem";
import { recoverStrict } from "./strict.js";

/** secp256k1 group order n and n/2 — the same constants recoverStrict enforces. */
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const HALF_N = SECP256K1_N >> 1n;

/** Signature policy of a verifier — exactly the knobs a deployment profile can switch (SEC-V01). */
export interface VerifierPolicy {
  /** Reject s > n/2 (EIP-2): off → a signature and its high-s twin are both accepted. */
  enforce_low_s: boolean;
  /** Reject r, s ∉ [1, n−1]: off → out-of-range scalars reach the recovery routine as-is. */
  check_range: boolean;
}

/**
 * secp256k1 recovery of an EIP-712 digest under a signature policy (SEC-V01).
 *
 * With every control on this IS recoverStrict (it calls it). Switching a control off removes
 * exactly that one check and nothing else — the lax combinations exist so a deployed profile
 * can exhibit the fault; never import them for verification you rely on. The v ∈ {27, 28} check
 * is never dropped: the relayer needs it to build calldata.
 */
export async function recoverWithPolicy(digest: Hex, signature: Hex, policy: VerifierPolicy): Promise<Address> {
  if (policy.enforce_low_s && policy.check_range) return recoverStrict(digest, signature);
  if (!/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("signature must be 65 bytes");
  const v = parseInt(signature.slice(130, 132), 16);
  if (v !== 27 && v !== 28) throw new Error("invalid v");
  const r = BigInt(`0x${signature.slice(2, 66)}`);
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  if (policy.check_range && (r === 0n || s === 0n || r >= SECP256K1_N || s >= SECP256K1_N)) {
    throw new Error("signature out of range");
  }
  if (policy.enforce_low_s && s > HALF_N) throw new Error("high-s signature rejected");
  return recoverAddress({ hash: digest, signature });
}
