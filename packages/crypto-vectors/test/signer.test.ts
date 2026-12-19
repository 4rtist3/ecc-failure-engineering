import { hashTypedData, parseSignature, recoverAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, test } from "vitest";
import { HALF_N, SECP256K1_N, recoverWithPolicy, type VerifierPolicy } from "../src/policy.js";
import { biasedNonce, signDigestWithNonce, signTypedDataWithPolicy, signerPolicyOf } from "../src/signer.js";
import { recoverStrict } from "../src/strict.js";

// anvil dev account #1 — the lab wallet's key (public by construction).
const SK: Hex = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const acct = privateKeyToAccount(SK);
const STRICT: VerifierPolicy = { enforce_low_s: true, check_range: true };
const NO_LOW_S: VerifierPolicy = { enforce_low_s: false, check_range: true };
const NO_RANGE: VerifierPolicy = { enforce_low_s: true, check_range: false };
const typedData = {
  domain: { name: "ECCLabSwapRouter", version: "1", chainId: 31337, verifyingContract: "0x0000000000000000000000000000000000000042" },
  types: { SwapOrder: [{ name: "owner", type: "address" }, { name: "nonce", type: "uint256" }] },
  primaryType: "SwapOrder",
  message: { owner: acct.address, nonce: 1n },
} as const;
const digest = hashTypedData(typedData);

const invN = (a: bigint) => {
  let r = 1n;
  for (let e = SECP256K1_N - 2n, b = ((a % SECP256K1_N) + SECP256K1_N) % SECP256K1_N; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % SECP256K1_N;
    b = (b * b) % SECP256K1_N;
  }
  return r;
};

/** The nonce behind a low-s normalised signature is k or −k: k' = (z + r·d)·s⁻¹ mod n. */
function nonceUsed(d: Hex, sig: Hex): { k: bigint; size: bigint } {
  const { r, s } = parseSignature(sig);
  const z = BigInt(d) % SECP256K1_N;
  const k = (((z + BigInt(r) * BigInt(SK)) * invN(BigInt(s))) % SECP256K1_N + SECP256K1_N) % SECP256K1_N;
  return { k, size: k < SECP256K1_N - k ? k : SECP256K1_N - k };
}

describe("lab wallet — SEC-N01", () => {
  test("explicit-nonce ECDSA is a valid, low-s signature", () => {
    for (let i = 0; i < 5; i++) {
      const sig = signDigestWithNonce(digest, SK, biasedNonce(1));
      expect(sig).toMatch(/^0x[0-9a-fA-F]{130}$/);
      expect(BigInt(parseSignature(sig).s)).toBeLessThanOrEqual(HALF_N);
    }
  });

  test("biasedNonce(8): every nonce has its top 8 bits zero", () => {
    for (let i = 0; i < 64; i++) {
      const k = biasedNonce(8);
      expect(k).toBeGreaterThan(0n);
      expect(k).toBeLessThan(2n ** 248n);
    }
    expect(() => biasedNonce(0)).toThrow(RangeError);
    expect(() => biasedNonce(129)).toThrow(RangeError);
  });

  test("msb_zero build: 24 orders all recover to the wallet, all nonces biased", async () => {
    for (let i = 0; i < 24; i++) {
      const sig = await signTypedDataWithPolicy({ ...typedData, message: { owner: acct.address, nonce: BigInt(i) } }, SK, {
        nonce: "msb_zero",
        zero_msb_bits: 8,
      });
      const h = hashTypedData({ ...typedData, message: { owner: acct.address, nonce: BigInt(i) } });
      expect(await recoverAddress({ hash: h, signature: sig })).toBe(acct.address);
      expect(nonceUsed(h, sig).size).toBeLessThan(2n ** 248n);
      expect(await recoverStrict(h, sig)).toBe(acct.address); // and the Router's policy still accepts it
    }
  });

  test("deterministic build is exactly viem's signature", async () => {
    const sig = await signTypedDataWithPolicy(typedData, SK, { nonce: "deterministic", zero_msb_bits: 0 });
    expect(sig).toBe(await acct.signTypedData(typedData));
  });

  test("signerPolicyOf: only a well-formed msb_zero section is honoured, a declared one is never downgraded", () => {
    expect(signerPolicyOf(undefined)).toEqual({ nonce: "deterministic", zero_msb_bits: 0 });
    expect(signerPolicyOf({ signer: { nonce: "msb_zero", zero_msb_bits: 8 } })).toEqual({ nonce: "msb_zero", zero_msb_bits: 8 });
    // msb_zero the wallet cannot honour is a lie about SEC-N01 — refused, never downgraded, whatever
    // the shape of the unusable bit count.
    for (const bits of [0, -1, 129, 1.5, "8", null, undefined]) {
      expect(() => signerPolicyOf({ signer: { nonce: "msb_zero", zero_msb_bits: bits } })).toThrow(/zero_msb_bits/);
    }
    // A section that does not declare the bias at all is not a claim: the safe default.
    expect(signerPolicyOf({ signer: { nonce: "whatever", zero_msb_bits: 8 } })).toEqual({ nonce: "deterministic", zero_msb_bits: 0 });
    expect(signerPolicyOf({ signer: {} })).toEqual({ nonce: "deterministic", zero_msb_bits: 0 });
  });
});

describe("verifier policy — SEC-V01", () => {
  const twin = (sig: Hex): Hex => {
    const { r, s, v } = parseSignature(sig);
    const s2 = SECP256K1_N - BigInt(s);
    return `0x${BigInt(r).toString(16).padStart(64, "0")}${s2.toString(16).padStart(64, "0")}${(v === 27n ? 28 : 27).toString(16)}` as Hex;
  };

  test("all controls on: identical to recoverStrict", async () => {
    const sig = await acct.signTypedData(typedData);
    expect(await recoverWithPolicy(digest, sig, STRICT)).toBe(await recoverStrict(digest, sig));
    await expect(recoverWithPolicy(digest, twin(sig), STRICT)).rejects.toThrow(/high-s/);
  });

  test("enforce_low_s off: the high-s twin is accepted — the fault", async () => {
    const sig = await acct.signTypedData(typedData);
    const t = twin(sig);
    expect(await recoverWithPolicy(digest, sig, NO_LOW_S)).toBe(acct.address);
    expect(await recoverWithPolicy(digest, t, NO_LOW_S)).toBe(acct.address);
    await expect(recoverWithPolicy(digest, t, STRICT)).rejects.toThrow(/high-s/);
  });

  test("check_range cannot be switched off — refused, never silently ignored; v is always checked", async () => {
    const sig = await acct.signTypedData(typedData);
    const zeroR = `0x${"00".repeat(32)}${sig.slice(66)}` as Hex;
    await expect(recoverWithPolicy(digest, zeroR, STRICT)).rejects.toThrow(); // recoverStrict: viem's own range check
    await expect(recoverWithPolicy(digest, zeroR, NO_LOW_S)).rejects.toThrow(/out of range/); // our explicit check
    // The recovery primitive rejects out-of-range scalars itself, so a policy that declares the range
    // check off is refused instead of being accepted and ignored (it used to be a silent no-op).
    for (const p of [NO_RANGE, { enforce_low_s: false, check_range: false }] as VerifierPolicy[]) {
      await expect(recoverWithPolicy(digest, sig, p)).rejects.toThrow(/check_range cannot be disabled/);
      await expect(recoverWithPolicy(digest, zeroR, p)).rejects.toThrow(/check_range cannot be disabled/);
    }
    // Length and v stay on for the only lax policy this implementation can express (low-s off).
    for (const bad of [`0x${sig.slice(2, 130)}00`, `0x${sig.slice(2, 130)}1e`, "0x1234", "0x"] as Hex[]) {
      await expect(recoverWithPolicy(digest, bad, NO_LOW_S)).rejects.toThrow();
    }
  });
});
