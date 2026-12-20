import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { ensureActiveReceiverKey, generateReceiverKey, resolveDecryptionKey } from "../../src/keys/receiverKeys.js";

/**
 * The receiver key lives in two places: a `key_metadata` row (database) and `<SECRETS_DIR>/receiver/<kid>.json`
 * (private half). They can drift apart — the volume survives `make lab-down`/`lab-up`, a restored snapshot or a
 * moved host while the secrets directory does not — and the API used to publish the row's public key anyway, so
 * every POST /orders came back `unknown_kid`. These tests pin the startup rule with a fake database (no Postgres
 * in the infra-free suite); the live path is covered by the in-stack e2e (scripts/e2e/stack.sh).
 */
type Row = { kid: string; public_material: Record<string, unknown>; retire_after: Date };

/** Minimal stand-in for the pool: records every statement, answers the one SELECT the key lookup issues. */
function fakeDb() {
  const calls: Array<{ sql: string; params?: unknown[] }> = [];
  const state = { rows: [] as Row[] };
  const db = {
    async query(sql: string, params?: unknown[]) {
      calls.push({ sql, params });
      if (sql.includes("SELECT kid, public_material")) return { rows: state.rows, rowCount: state.rows.length };
      return { rows: [], rowCount: 1 };
    },
  };
  return { db: db as any, calls, state };
}

const T0 = new Date("2026-12-20T00:00:00Z");
const later = (ms: number) => new Date(T0.getTime() + ms);

let secrets: string;
beforeEach(() => {
  secrets = mkdtempSync(join(tmpdir(), "ecclab-receiver-"));
});
afterEach(() => {
  rmSync(secrets, { recursive: true, force: true });
});

/** A fake db holding one ACTIVE row whose private half is on disk, as `ensureActiveReceiverKey` would find it. */
async function seeded() {
  const f = fakeDb();
  const { kid } = await generateReceiverKey(f.db, secrets, T0);
  f.state.rows = [{ kid, public_material: { kty: "EC", crv: "P-256" }, retire_after: later(30 * 24 * 3600 * 1000) }];
  f.calls.length = 0;
  return { kid, ...f };
}

describe("receiver key startup", () => {
  test("a usable active key is kept, not rotated", async () => {
    const { kid, db, calls } = await seeded();
    const events: Array<Record<string, unknown>> = [];
    const got = await ensureActiveReceiverKey(db, secrets, later(1000), (obj) => events.push(obj));
    expect(got.kid).toBe(kid);
    expect(events).toEqual([]);
    expect(calls.some((c) => c.sql.includes("SET status = 'retired' WHERE kid"))).toBe(false);
  });

  test("an active row whose private half is gone is retired and a new key is minted", async () => {
    const { kid, db, calls } = await seeded();
    rmSync(join(secrets, "receiver", `${kid}.json`));
    const events: Array<Record<string, unknown>> = [];
    const got = await ensureActiveReceiverKey(db, secrets, later(1000), (obj) => events.push(obj));
    expect(got.kid).not.toBe(kid);
    expect(events).toEqual([{ event: "receiver_key_retired", kid, reason: "private_material_missing" }]);
    const retire = calls.find((c) => c.sql.includes("SET status = 'retired' WHERE kid"));
    expect(retire?.params?.[0]).toBe(kid);
    // The lost key can never decrypt again (no private half), and the minted one can.
    expect(await resolveDecryptionKey(db, secrets, kid, later(2000))).toBeNull();
    expect(await resolveDecryptionKey(db, secrets, got.kid, later(2000))).not.toBeNull();
  });

  test("a private file that is not a key is treated as missing", async () => {
    const { kid, db } = await seeded();
    writeFileSync(join(secrets, "receiver", `${kid}.json`), `{"kid":"${kid}","kty":"EC","crv":"P-256","d":"not-a-scalar"}`);
    const got = await ensureActiveReceiverKey(db, secrets, later(1000));
    expect(got.kid).not.toBe(kid);
    expect(await resolveDecryptionKey(db, secrets, got.kid, later(2000))).not.toBeNull();
  });
});
