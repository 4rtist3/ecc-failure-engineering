import { randomBytes } from "node:crypto";
import type { Db } from "../db/pool.js";

export const CHALLENGE_TTL_S = 120;

export interface Challenge { nonce: string; exp: number }

/** Seam so the login logic is testable without Postgres. One outstanding challenge per address. */
export interface ChallengeStore {
  issue(address: string, now: Date): Promise<Challenge>;
  peek(address: string, now: Date): Promise<Challenge | null>;
  /** Atomically delete the exact challenge; true only for the single caller that wins (single use). */
  consume(address: string, nonce: string, now: Date): Promise<boolean>;
}

const key = (a: string) => a.toLowerCase();
const fresh = (now: Date): Challenge => ({ nonce: randomBytes(16).toString("hex"), exp: Math.floor(now.getTime() / 1000) + CHALLENGE_TTL_S });

/** The exact text the wallet signs (EIP-191 personal_sign). Built server-side from the stored challenge. */
export const challengeMessage = (address: string, c: Challenge) =>
  `ecclab login\naddress: ${key(address)}\nnonce: ${c.nonce}\nexpires: ${c.exp}`;

export class PgChallengeStore implements ChallengeStore {
  constructor(private db: Db) {}
  async issue(address: string, now: Date) {
    const nowSec = Math.floor(now.getTime() / 1000);
    const c = fresh(now);
    // Atomic: keep an unexpired outstanding challenge instead of overwriting it (ON CONFLICT ... WHERE).
    for (let attempt = 0; attempt < 3; attempt++) {
      const r = await this.db.query(
        `WITH ins AS (
           INSERT INTO auth_challenges (address, nonce, exp) VALUES ($1, $2, $3)
           ON CONFLICT (address) DO UPDATE SET nonce = EXCLUDED.nonce, exp = EXCLUDED.exp
           WHERE auth_challenges.exp <= $4
           RETURNING nonce, exp
         )
         SELECT nonce, exp FROM ins
         UNION ALL
         SELECT nonce, exp FROM auth_challenges WHERE address = $1 AND exp > $4
         LIMIT 1`,
        [key(address), c.nonce, c.exp, nowSec],
      );
      if (r.rows[0]) return { nonce: r.rows[0].nonce, exp: Number(r.rows[0].exp) };
    }
    throw new Error("could not issue auth challenge");
  }
  async peek(address: string, now: Date) {
    const r = await this.db.query(`SELECT nonce, exp FROM auth_challenges WHERE address = $1 AND exp > $2`, [key(address), Math.floor(now.getTime() / 1000)]);
    return r.rows[0] ? { nonce: r.rows[0].nonce, exp: Number(r.rows[0].exp) } : null;
  }
  async consume(address: string, nonce: string, now: Date) {
    const r = await this.db.query(`DELETE FROM auth_challenges WHERE address = $1 AND nonce = $2 AND exp > $3`, [key(address), nonce, Math.floor(now.getTime() / 1000)]);
    return r.rowCount === 1;
  }
}
