import { hashTypedData, recoverAddress, serializeSignature, toHex, type Hex, type TypedDataDefinition } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { HALF_N, SECP256K1_N } from "./policy.js";

/**
 * The lab WALLET's signing primitive (SEC-N01) — the counterpart of the verifier policy.
 *
 * `nonce: "deterministic"` → the ordinary path (viem, RFC 6979): full-range nonce, nothing to exploit.
 * `nonce: "msb_zero"`      → SEC-N01 off: k is drawn from [1, 2^(256−b)), i.e. its top b bits are
 *   always zero. Every (h, r, s) then says "k was small", and a few dozen such signatures are an
 *   instance of the Hidden Number Problem — the lattice of Track E recovers d (lab/track_e).
 * Which build is in use is decided by the deployed profile only (deploy/profiles/<p>.yaml →
 * /config.faults.signer); the user never picks it.
 *
 * Everything here is plain bigint maths and deliberately NOT constant-time — it signs with the
 * lab's public dev keys, never with anything of value.
 */

export interface SignerFault {
  nonce: "deterministic" | "msb_zero";
  zero_msb_bits: number;
}

export const SECP256K1_P = 2n ** 256n - 2n ** 32n - 977n;
const G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

const modP = (v: bigint) => ((v % SECP256K1_P) + SECP256K1_P) % SECP256K1_P;
const modN = (v: bigint) => ((v % SECP256K1_N) + SECP256K1_N) % SECP256K1_N;

type Jac = readonly [bigint, bigint, bigint];
const INF: Jac = [1n, 1n, 0n];

function dbl([x, y, z]: Jac): Jac {
  if (z === 0n || y === 0n) return INF;
  const yy = modP(y * y);
  const s = modP(4n * x * yy);
  const m = modP(3n * x * x); // a = 0
  const x3 = modP(m * m - 2n * s);
  return [x3, modP(m * (s - x3) - 8n * yy * yy), modP(2n * y * z)];
}

function add(p: Jac, q: Jac): Jac {
  const [x1, y1, z1] = p;
  const [x2, y2, z2] = q;
  if (z1 === 0n) return q;
  if (z2 === 0n) return p;
  const z1z1 = modP(z1 * z1);
  const z2z2 = modP(z2 * z2);
  const u1 = modP(x1 * z2z2);
  const u2 = modP(x2 * z1z1);
  const s1 = modP(y1 * z2 * z2z2);
  const s2 = modP(y2 * z1 * z1z1);
  if (u1 === u2) return s1 === s2 ? dbl(p) : INF;
  const h = modP(u2 - u1);
  const i = modP(4n * h * h);
  const j = modP(h * i);
  const r = modP(2n * modP(s2 - s1));
  const v = modP(u1 * i);
  const x3 = modP(r * r - j - 2n * v);
  const y3 = modP(r * modP(v - x3) - 2n * s1 * j);
  const z3 = modP(modP((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h);
  return [x3, y3, z3];
}

function mulGenerator(k: bigint): { x: bigint; y: bigint } {
  let acc = INF;
  let base: Jac = [G.x, G.y, 1n];
  for (let e = k; e > 0n; e >>= 1n) {
    if (e & 1n) acc = add(acc, base);
    base = dbl(base);
  }
  if (acc[2] === 0n) throw new Error("k·G is the identity");
  // p is prime: a^(p−2) is the inverse.
  let zi = 1n;
  for (let e = SECP256K1_P - 2n, b = acc[2]; e > 0n; e >>= 1n) {
    if (e & 1n) zi = modP(zi * b);
    b = modP(b * b);
  }
  const zi2 = modP(zi * zi);
  return { x: modP(acc[0] * zi2), y: modP(acc[1] * zi2 * zi) };
}

const invN = (a: bigint): bigint => {
  let r = 1n;
  for (let e = SECP256K1_N - 2n, b = modN(a); e > 0n; e >>= 1n) {
    if (e & 1n) r = modN(r * b);
    b = modN(b * b);
  }
  return r;
};

/** SEC-N01 off: uniform k in [1, 2^(256−bits)) — top `bits` bits zero, never zero itself. */
export function biasedNonce(bits: number): bigint {
  if (!Number.isInteger(bits) || bits < 1 || bits > 128) throw new RangeError("zero_msb_bits must be an integer in [1, 128]");
  for (;;) {
    const bytes = new Uint8Array(32);
    globalThis.crypto.getRandomValues(bytes);
    const k = BigInt(`0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`) >> BigInt(bits);
    if (k > 0n) return k;
  }
}

/** ECDSA over an arbitrary 32-byte digest with an explicit nonce; low-s, v ∈ {27, 28}. */
export function signDigestWithNonce(digest: Hex, secret: Hex, k: bigint): Hex {
  const d = BigInt(secret);
  const z = BigInt(digest) % SECP256K1_N;
  const R = mulGenerator(k);
  const r = R.x % SECP256K1_N;
  if (r === 0n) throw new Error("nonce gives r = 0; draw again");
  let s = modN(invN(k) * (z + r * d));
  if (s === 0n) throw new Error("nonce gives s = 0; draw again");
  if (R.x >= SECP256K1_N) throw new Error("r overflow (R.x ≥ n) is not encodable as yParity 0/1");
  let yParity = Number(R.y & 1n);
  if (s > HALF_N) {
    s = SECP256K1_N - s;
    yParity ^= 1;
  }
  return serializeSignature({ r: toHex(r, { size: 32 }), s: toHex(s, { size: 32 }), yParity });
}

/**
 * Read the wallet's nonce policy from a /config body; anything that does not declare a bias is the
 * safe default.
 *
 * A section that DECLARES the bias must be honourable: `msb_zero` whose `zero_msb_bits` is not an
 * integer in [1, 128] is refused, never downgraded — signing deterministically while the profile
 * still claims SEC-N01 is off would be a lie about the deployed control. (The deployment profile
 * loader is stricter still, deploy/profiles allows at most 32 bits; 128 is what this signer can
 * express.) The deployed backend refuses such a profile at load time, so this is the second gate.
 */
export function signerPolicyOf(faults: unknown): SignerFault {
  const s = (faults as { signer?: { nonce?: unknown; zero_msb_bits?: unknown } } | undefined)?.signer;
  if (s?.nonce !== "msb_zero") return { nonce: "deterministic", zero_msb_bits: 0 };
  const bits = s.zero_msb_bits;
  if (typeof bits !== "number" || !Number.isInteger(bits) || bits < 1 || bits > 128) {
    throw new Error("signer.nonce msb_zero needs an integer zero_msb_bits in [1, 128]");
  }
  return { nonce: "msb_zero", zero_msb_bits: bits };
}

/** Typed data arrives over JSON-RPC as JSON, so uint/int fields are strings. Turn them back into bigint. */
export function reviveTypedData(td: TypedDataDefinition): TypedDataDefinition {
  const types = td.types as Record<string, readonly { name: string; type: string }[]>;
  const walk = (primaryType: string, value: unknown): unknown => {
    if (Array.isArray(value)) return value.map((v) => walk(primaryType, v));
    if (!value || typeof value !== "object") return value;
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const field of types[primaryType] ?? []) {
      const v = src[field.name];
      if (/^u?int\d*$/.test(field.type) && (typeof v === "string" || typeof v === "number")) out[field.name] = BigInt(v);
      else if (types[field.type]) out[field.name] = walk(field.type, v);
      else out[field.name] = v;
    }
    return out;
  };
  return { ...td, message: walk(td.primaryType, td.message) } as TypedDataDefinition;
}

/** The `eth_signTypedData_v4` flavour: the second RPC parameter, as sent by viem, signed under a policy. */
export function signSerializedTypedData(json: string, secret: Hex, policy: SignerFault): Promise<Hex> {
  return signTypedDataWithPolicy(reviveTypedData(JSON.parse(json) as TypedDataDefinition), secret, policy);
}

/** EIP-712 signing under a wallet nonce policy. `deterministic` is the standard viem path. */
export async function signTypedDataWithPolicy(
  typedData: TypedDataDefinition,
  secret: Hex,
  policy: SignerFault,
): Promise<Hex> {
  if (policy.nonce === "deterministic") return privateKeyToAccount(secret).signTypedData(typedData);
  if (policy.nonce !== "msb_zero") throw new Error(`unknown signer.nonce ${JSON.stringify(policy.nonce)}`);
  const digest = hashTypedData(typedData);
  const sig = signDigestWithNonce(digest, secret, biasedNonce(policy.zero_msb_bits));
  const expected = privateKeyToAccount(secret).address;
  if ((await recoverAddress({ hash: digest, signature: sig })).toLowerCase() !== expected.toLowerCase()) {
    throw new Error("lab wallet produced a signature that does not recover to its own address");
  }
  return sig;
}
