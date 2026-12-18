import type { FastifyReply, FastifyRequest } from "fastify";
import { decodeProtectedHeader, jwtVerify } from "jose";
import { sendError } from "../api/errors.js";
import type { JwtKeyring } from "../keys/jwtKeys.js";
import { JWT_AUDIENCE, JWT_ISSUER } from "./token.js";

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n; // P-256 group order
const HALF_N = N >> 1n;

export interface VerifyPolicy {
  /**
   * Strict (true) rejects a non-canonical (high-s) ES256 signature. Wired from the fault profile
   * through SEC-V01 (verifier.enforce_low_s). When SEC-V01 is OFF (G_weak_policy) this is false and
   * the verifier accepts the malleated twin (r, n-s) of a genuine signature. Every other check
   * (pinned alg, kid allowlist, iss/aud/exp) stays on: the weakness is exactly one control.
   */
  canonicalSignature: boolean;
}
export const STRICT: VerifyPolicy = { canonicalSignature: true };

export class JwtError extends Error {}

/** Verify an access token. Returns the claims or throws JwtError. */
export async function verifyJwt(token: string, ring: JwtKeyring, policy: VerifyPolicy, now: Date): Promise<{ sub: string; kid: string }> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) throw new JwtError("malformed");
    const h = decodeProtectedHeader(token);
    if (h.alg !== "ES256") throw new JwtError("alg must be ES256");
    // Explicit type: an access token is a `JWT`. A token minted for another purpose under the same
    // signing key (e.g. `at+jwt`) or with no `typ` at all must never be replayed as a session.
    if (h.typ !== "JWT") throw new JwtError("typ must be JWT");
    if (h.jwk || h.jku || h.x5u || h.x5c || h.crit) throw new JwtError("embedded key material not allowed");
    const kid = h.kid;
    const pub = typeof kid === "string" ? ring.publicKeys.get(kid) : undefined;
    if (!pub || typeof kid !== "string") throw new JwtError("unknown kid");
    if (pub.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new JwtError("key is not P-256");
    const sig = Buffer.from(parts[2], "base64url");
    if (sig.length !== 64) throw new JwtError("bad signature length");
    const r = BigInt(`0x${sig.subarray(0, 32).toString("hex")}`);
    const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
    if (r < 1n || r >= N || s < 1n || s >= N) throw new JwtError("signature out of range");
    if (policy.canonicalSignature && s > HALF_N) throw new JwtError("non-canonical (high-s) signature");
    const { payload } = await jwtVerify(token, pub, {
      algorithms: ["ES256"],
      issuer: JWT_ISSUER,
      audience: JWT_AUDIENCE,
      currentDate: now,
      requiredClaims: ["exp", "sub", "iss", "aud"],
    });
    if (typeof payload.sub !== "string") throw new JwtError("sub missing");
    return { sub: payload.sub, kid };
  } catch (e) {
    throw e instanceof JwtError ? e : new JwtError(String((e as { code?: string })?.code ?? "invalid token"));
  }
}

export interface AuthDeps {
  ring: JwtKeyring;
  policy: VerifyPolicy;
  now: () => Date;
}

/** preHandler: 401 unless a valid Bearer token is present. The verified subject lands on req.jwtSub. */
export function requireJwt(auth: AuthDeps | undefined) {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    const m = /^Bearer ([A-Za-z0-9._-]+)$/.exec(req.headers.authorization ?? "");
    if (!auth || !m) return sendError(req, reply, 401, "UNAUTHORIZED", "bearer token required");
    try {
      (req as any).jwtSub = (await verifyJwt(m[1], auth.ring, auth.policy, auth.now())).sub;
    } catch {
      return sendError(req, reply, 401, "UNAUTHORIZED", "invalid token");
    }
  };
}
