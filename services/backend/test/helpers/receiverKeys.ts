import type { JWK } from "jose";
import type { Db } from "../../src/db/pool.js";

/**
 * Test-only read of a receiver key's public JWK straight from key_metadata.
 * Production never needs it: the API serves `activeReceiverKey`, and the decrypt path resolves the
 * private JWK. Kept out of src/ so the shipped module has no unused export (review L9).
 */
export async function publicKeyOf(db: Db, kid: string): Promise<JWK | null> {
  const r = await db.query(`SELECT public_material FROM key_metadata WHERE kid = $1`, [kid]);
  return r.rows[0]?.public_material ?? null;
}
