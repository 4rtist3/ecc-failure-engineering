import { randomBytes } from "node:crypto";
import { CHALLENGE_TTL_S, type Challenge, type ChallengeStore } from "../../src/auth/challenge.js";

const key = (a: string) => a.toLowerCase();
const fresh = (now: Date): Challenge => ({ nonce: randomBytes(16).toString("hex"), exp: Math.floor(now.getTime() / 1000) + CHALLENGE_TTL_S });

/**
 * In-memory ChallengeStore, TEST ONLY: production wires PgChallengeStore (src/main/api.ts), so this
 * class has no business in the shipped module (review L9). Same semantics as the Postgres one:
 * one outstanding challenge per address, never overwritten while unexpired, single use.
 */
export class MemoryChallengeStore implements ChallengeStore {
  private m = new Map<string, Challenge>();
  async issue(address: string, now: Date) {
    const existing = await this.peek(address, now);
    if (existing) return existing; // keep the outstanding challenge; never overwrite/race a login in flight
    const c = fresh(now);
    this.m.set(key(address), c);
    return c;
  }
  async peek(address: string, now: Date) {
    const c = this.m.get(key(address));
    return c && c.exp > now.getTime() / 1000 ? c : null;
  }
  async consume(address: string, nonce: string, now: Date) {
    const c = this.m.get(key(address));
    if (!c || c.nonce !== nonce || c.exp <= now.getTime() / 1000) return false;
    this.m.delete(key(address));
    return true;
  }
}
