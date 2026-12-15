/**
 * NIST P-256 (secp256r1) arithmetic for the order receiver — control SEC-C01.
 *
 * `isOnP256` is the CONTROL: the strict receiver runs it on the attacker-supplied ephemeral point
 * before any key agreement, so an off-curve point is refused before d·P is ever computed.
 *
 * `p256EcdhX` is the primitive both receivers end in. It deliberately does NOT validate its input:
 * on the curve equations alone the scalar-multiplication formulas never use `b`, so a point on any
 * curve y² = x³ − 3x + b' is multiplied just as happily as a real P-256 point — which is the whole
 * invalid-curve story. Plain bigint maths, not constant-time: acceptable only because the strict
 * path never feeds it anything and the legacy path (decryptEnvelopeLegacy) is itself the fault
 * under study.
 */

const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const P256_BYTES = 32;

const mod = (v: bigint) => ((v % P) + P) % P;

/** y² ≡ x³ − 3x + b (mod p) with both coordinates in [0, p). */
export function isOnP256(x: bigint, y: bigint): boolean {
  return x >= 0n && y >= 0n && x < P && y < P && mod(y * y - (x * x * x - 3n * x + B)) === 0n;
}

/** Jacobian (X:Y:Z); Z = 0 is the point at infinity. */
type Jac = readonly [bigint, bigint, bigint];
const INF: Jac = [1n, 1n, 0n];

function dbl([x, y, z]: Jac): Jac {
  if (z === 0n || y === 0n) return INF;
  const yy = mod(y * y);
  const s = mod(4n * x * yy);
  const m = mod(3n * mod(x - z * z) * mod(x + z * z)); // a = −3 → 3(X−Z²)(X+Z²)
  const x3 = mod(m * m - 2n * s);
  return [x3, mod(m * (s - x3) - 8n * yy * yy), mod(2n * y * z)];
}

function add(p: Jac, q: Jac): Jac {
  const [x1, y1, z1] = p;
  const [x2, y2, z2] = q;
  if (z1 === 0n) return q;
  if (z2 === 0n) return p;
  const z1z1 = mod(z1 * z1);
  const z2z2 = mod(z2 * z2);
  const u1 = mod(x1 * z2z2);
  const u2 = mod(x2 * z1z1);
  const s1 = mod(y1 * z2 * z2z2);
  const s2 = mod(y2 * z1 * z1z1);
  if (u1 === u2) return s1 === s2 ? dbl(p) : INF;
  const h = mod(u2 - u1);
  const i = mod(4n * h * h); // (2H)²
  const j = mod(h * i);
  const r = mod(2n * mod(s2 - s1));
  const v = mod(u1 * i);
  const x3 = mod(r * r - j - 2n * v);
  const y3 = mod(r * mod(v - x3) - 2n * s1 * j);
  const z3 = mod(mod((z1 + z2) * (z1 + z2) - z1z1 - z2z2) * h);
  return [x3, y3, z3];
}

const inv = (a: bigint): bigint => {
  let r = 1n;
  for (let e = P - 2n, b = mod(a); e > 0n; e >>= 1n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
  }
  return r;
};

/** Affine d·(x, y) — or null for the point at infinity. No validity check on (x, y): see the header. */
export function p256Multiply(d: bigint, x: bigint, y: bigint): { x: bigint; y: bigint } | null {
  if (d <= 0n) throw new RangeError("scalar must be positive");
  let acc = INF;
  let base: Jac = [mod(x), mod(y), 1n];
  for (let k = d; k > 0n; k >>= 1n) {
    if (k & 1n) acc = add(acc, base);
    base = dbl(base);
  }
  if (acc[2] === 0n) return null;
  const zi = inv(acc[2]);
  const zi2 = mod(zi * zi);
  return { x: mod(acc[0] * zi2), y: mod(acc[1] * zi2 * zi) };
}

/**
 * x-coordinate of d·(x, y) as 32 big-endian bytes (the ECDH shared secret Z of RFC 7518).
 * The point at infinity encodes as all zeroes — a fixed convention, so the attacker can compute
 * the same value for a candidate d mod q and the accept/reject of the tag becomes an oracle.
 */
export function p256EcdhX(d: bigint, x: bigint, y: bigint): Uint8Array {
  const pt = p256Multiply(d, x, y);
  const out = new Uint8Array(P256_BYTES);
  if (pt) out.set(Buffer.from(pt.x.toString(16).padStart(2 * P256_BYTES, "0"), "hex"));
  return out;
}
