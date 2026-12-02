import { generateKeyPair, exportJWK } from "jose";
import { describe, expect, it } from "vitest";
import { ENVELOPE_TYP, encryptOrder } from "./envelope.js";

describe("encryptOrder", () => {
  it("produces a 5-part JWE with the expected protected header", async () => {
    const { publicKey } = await generateKeyPair("ECDH-ES", { crv: "P-256" });
    const jwk = await exportJWK(publicKey);
    const jwe = await encryptOrder({ hello: "world" }, jwk, "kid-1");
    const parts = jwe.split(".");
    expect(parts).toHaveLength(5);
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
    expect(header).toMatchObject({ alg: "ECDH-ES", enc: "A256GCM", kid: "kid-1", typ: ENVELOPE_TYP });
  });
});
