import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import { withTransaction, type Db } from "../db/pool.js";

const PURPOSE = "receiver-ecdh";
const DEFAULT_VALIDITY_MS = 30 * 24 * 3600 * 1000;

const secretPath = (dir: string, kid: string) => join(dir, "receiver", `${kid}.json`);

/** New P-256 receiver key: private JWK on disk (0600), public JWK + validity in key_metadata. */
export async function generateReceiverKey(db: Db, secretsDir: string, now: Date): Promise<{ kid: string }> {
  const kid = `rx-${now.toISOString().slice(0, 10)}-${randomBytes(4).toString("hex")}`;
  const { publicKey, privateKey } = await generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
  const priv = await exportJWK(privateKey);
  const pub = await exportJWK(publicKey);
  mkdirSync(join(secretsDir, "receiver"), { recursive: true, mode: 0o700 });
  writeFileSync(secretPath(secretsDir, kid), JSON.stringify({ ...priv, kid }), { mode: 0o600 });
  chmodSync(secretPath(secretsDir, kid), 0o600);
  await withTransaction(db, async (tx) => {
    await retireExpired(tx, now);
    await tx.query(
      `INSERT INTO key_metadata (kid, purpose, public_material, valid_from, retire_after, status)
       VALUES ($1, $2, $3, $4, $5, 'active')`,
      [kid, PURPOSE, JSON.stringify({ kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y }), now, new Date(now.getTime() + DEFAULT_VALIDITY_MS)],
    );
  });
  return { kid };
}

/** Keys past retire_after can never decrypt again: mark them retired. */
async function retireExpired(db: Db, now: Date) {
  await db.query(
    `UPDATE key_metadata SET status = 'retired' WHERE purpose = $1 AND status IN ('active', 'retiring') AND retire_after <= $2`,
    [PURPOSE, now],
  );
}

/** Startup helper: return the usable active key, creating one when none is valid (an expired one is retired first). */
export async function ensureActiveReceiverKey(db: Db, secretsDir: string, now: Date): Promise<{ kid: string }> {
  const k = await activeReceiverKey(db, now);
  return k ? { kid: k.kid } : generateReceiverKey(db, secretsDir, now);
}

/** Publish a new kid; the old active key becomes `retiring` until now + overlapMs, then stops decrypting. */
export async function rotate(db: Db, secretsDir: string, now: Date, overlapMs: number): Promise<{ newKid: string; retiringKid: string | null }> {
  await retireExpired(db, now);
  // LEAST: rotation may shorten an active key's life but never extends (or revives) it.
  const old = await db.query(
    `UPDATE key_metadata SET status = 'retiring', retire_after = LEAST(COALESCE(retire_after, $2), $2)
     WHERE purpose = $1 AND status = 'active' RETURNING kid`,
    [PURPOSE, new Date(now.getTime() + overlapMs)],
  );
  const { kid } = await generateReceiverKey(db, secretsDir, now);
  return { newKid: kid, retiringKid: old.rows[0]?.kid ?? null };
}

export async function activeReceiverKey(db: Db, now: Date): Promise<{ kid: string; jwk: JWK; validUntil: string } | null> {
  const r = await db.query(
    `SELECT kid, public_material, retire_after FROM key_metadata
     WHERE purpose = $1 AND status = 'active' AND valid_from <= $2 AND (retire_after IS NULL OR retire_after > $2)`,
    [PURPOSE, now],
  );
  const row = r.rows[0];
  return row ? { kid: row.kid, jwk: row.public_material, validUntil: row.retire_after?.toISOString() ?? null } : null;
}

export async function publicKeyOf(db: Db, kid: string): Promise<JWK | null> {
  const r = await db.query(`SELECT public_material FROM key_metadata WHERE kid = $1`, [kid]);
  return r.rows[0]?.public_material ?? null;
}

/** True while `kid` may still decrypt: active, or retiring inside its overlap window. */
async function usableKid(db: Db, kid: string, now: Date): Promise<boolean> {
  const r = await db.query(
    `SELECT 1 FROM key_metadata
     WHERE kid = $1 AND purpose = $2 AND status IN ('active', 'retiring') AND valid_from <= $3
       AND (retire_after IS NULL OR retire_after > $3)`,
    [kid, PURPOSE, now],
  );
  return !!r.rowCount;
}

function readPrivateJwk(secretsDir: string, kid: string): JWK | null {
  try {
    return JSON.parse(readFileSync(secretPath(secretsDir, kid), "utf8")) as JWK;
  } catch {
    return null;
  }
}

/** Private key for `kid` only while it is active, or retiring and still inside its window. */
export async function resolveDecryptionKey(db: Db, secretsDir: string, kid: string, now: Date): Promise<CryptoKey | null> {
  const jwk = (await usableKid(db, kid, now)) ? readPrivateJwk(secretsDir, kid) : null;
  if (!jwk) return null;
  try {
    return (await importJWK(jwk, "ECDH-ES")) as CryptoKey;
  } catch {
    return null;
  }
}

/**
 * Same validity rule, but the raw private JWK instead of a CryptoKey — consumed only by the
 * legacy receiver (decryptEnvelopeLegacy, profile with receiver.validate_point=false), which needs
 * the scalar `d` because it performs the key agreement itself instead of WebCrypto.
 */
export async function resolveReceiverPrivateJwk(db: Db, secretsDir: string, kid: string, now: Date): Promise<JWK | null> {
  return (await usableKid(db, kid, now)) ? readPrivateJwk(secretsDir, kid) : null;
}
