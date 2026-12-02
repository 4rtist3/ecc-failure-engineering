import { CompactEncrypt, importJWK, type JWK } from "jose";

export const ENVELOPE_TYP = "ecclab-order+jwe";

/** Client side (CLI, tests, DApp): encrypt the order payload to the receiver's published P-256 key. */
export async function encryptOrderPayload(payload: object, receiverJwk: JWK, kid: string): Promise<string> {
  const key = await importJWK({ kty: receiverJwk.kty, crv: receiverJwk.crv, x: receiverJwk.x, y: receiverJwk.y }, "ECDH-ES");
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM", kid, typ: ENVELOPE_TYP })
    .encrypt(key);
}
