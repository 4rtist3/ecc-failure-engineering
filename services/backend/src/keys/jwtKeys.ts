import { generateKeyPairSync, createPrivateKey, createPublicKey, randomBytes, type KeyObject } from "node:crypto";
import { chmodSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/** Purpose label of the key kept in <secrets>/jwt (the api's read-write secret mount). */
export const JWT_KEY_PURPOSE = "api-token-signing";

export interface JwtKeyring {
  /** kid the api signs new tokens with. */
  signKid: string;
  signKey: KeyObject;
  /** Verifier allowlist: kid -> P-256 public key. Anything else is "unknown kid". */
  publicKeys: Map<string, KeyObject>;
}

const isP256 = (k: KeyObject) => k.asymmetricKeyType === "ec" && k.asymmetricKeyDetails?.namedCurve === "prime256v1";

/** Fresh in-memory P-256 keyring (tests, and the first-boot path of loadOrCreateJwtKeyring). */
export function newJwtKeyring(kid = `jwt-${new Date().toISOString().slice(0, 10)}-${randomBytes(4).toString("hex")}`): JwtKeyring {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { signKid: kid, signKey: privateKey, publicKeys: new Map([[kid, publicKey]]) };
}

/**
 * Load every <secretsDir>/jwt/<kid>.json (private JWK, mode 0600); generate one when none exists.
 * Files that are not EC P-256 private keys are refused outright. The newest key signs; all are allowlisted.
 */
export function loadOrCreateJwtKeyring(secretsDir: string, now: Date = new Date()): JwtKeyring {
  const dir = join(secretsDir, "jwt");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const load = () =>
    readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => {
        const j = JSON.parse(readFileSync(join(dir, f), "utf8"));
        if (j.purpose !== JWT_KEY_PURPOSE || typeof j.kid !== "string" || j.kty !== "EC" || j.crv !== "P-256" || typeof j.d !== "string") {
          throw new Error(`jwt key ${f}: not a P-256 ${JWT_KEY_PURPOSE} private JWK`);
        }
        const priv = createPrivateKey({ key: j, format: "jwk" });
        if (!isP256(priv)) throw new Error(`jwt key ${f}: not on P-256`);
        return { kid: j.kid as string, created: Number(j.created ?? 0), priv };
      });
  let keys = load();
  if (keys.length === 0) {
    const kid = `jwt-${now.toISOString().slice(0, 10)}-${randomBytes(4).toString("hex")}`;
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = { ...privateKey.export({ format: "jwk" }), kid, purpose: JWT_KEY_PURPOSE, created: now.getTime() };
    const path = join(dir, `${kid}.json`);
    writeFileSync(path, JSON.stringify(jwk), { mode: 0o600 });
    chmodSync(path, 0o600);
    keys = load();
  }
  keys.sort((a, b) => b.created - a.created);
  return {
    signKid: keys[0].kid,
    signKey: keys[0].priv,
    publicKeys: new Map(keys.map((k) => [k.kid, createPublicKey(k.priv)])),
  };
}
