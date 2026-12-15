import { SignJWT } from "jose";
import type { JwtKeyring } from "../keys/jwtKeys.js";

export const JWT_ISSUER = "ecclab-api";
export const JWT_AUDIENCE = "ecclab-dapp";
export const JWT_TTL_S = 900;

/** ES256 access token: header {alg, kid, typ}, claims {iss, aud, sub=address, iat, exp}. */
export async function issueToken(ring: JwtKeyring, address: string, now: Date): Promise<string> {
  const iat = Math.floor(now.getTime() / 1000);
  const raw = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: ring.signKid, typ: "JWT" })
    .setIssuer(JWT_ISSUER)
    .setAudience(JWT_AUDIENCE)
    .setSubject(address.toLowerCase())
    .setIssuedAt(iat)
    .setExpirationTime(iat + JWT_TTL_S)
    .sign(ring.signKey);
  return lowS(raw);
}

const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/**
 * ECDSA signers (WebCrypto) emit high-s about half the time. The strict verifier demands the
 * canonical low-s form, so the issuer normalises (r, s) -> (r, n-s) when needed; the signing input
 * is untouched and (r, n-s) verifies exactly as (r, s) does.
 */
function lowS(jwt: string): string {
  const i = jwt.lastIndexOf(".");
  const sig = Buffer.from(jwt.slice(i + 1), "base64url");
  const s = BigInt(`0x${sig.subarray(32).toString("hex")}`);
  if (s <= N >> 1n) return jwt;
  return `${jwt.slice(0, i + 1)}${Buffer.concat([sig.subarray(0, 32), Buffer.from((N - s).toString(16).padStart(64, "0"), "hex")]).toString("base64url")}`;
}
