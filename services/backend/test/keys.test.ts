import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { makeClient } from "../src/chain.js";
import { loadConfig } from "../src/config.js";
import { ensureActiveReceiverKey, generateReceiverKey, resolveDecryptionKey, rotate } from "../src/keys/receiverKeys.js";
import { freshDb, type TestDb } from "./helpers/db.js";

let db: TestDb;
let secrets: string;
beforeEach(async () => {
  db = await freshDb();
  secrets = mkdtempSync(join(tmpdir(), "ecclab-secrets-"));
});
afterEach(async () => {
  await db.close();
});

const T0 = new Date("2026-12-02T00:00:00Z");
const later = (ms: number) => new Date(T0.getTime() + ms);

describe("receiver keys", () => {
  test("API15_public_jwk_has_no_private_fields", async () => {
    const { kid } = await generateReceiverKey(db.pool, secrets, T0);
    const cfg = loadConfig();
    const app = buildApp({ cfg, client: makeClient(cfg), db: db.pool, now: () => T0 });
    const r = await app.inject({ method: "GET", url: "/receiver-key" });
    await app.close();
    expect(r.statusCode).toBe(200);
    const body = r.json();
    expect(body.kid).toBe(kid);
    expect(Object.keys(body.jwk).sort()).toEqual(["crv", "kty", "x", "y"]);
    expect(body.jwk).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(JSON.stringify(body)).not.toContain('"d"');
    const row = await db.pool.query("SELECT public_material FROM key_metadata WHERE kid = $1", [kid]);
    expect(row.rows[0].public_material.d).toBeUndefined();
  });

  test("secret_file_mode_0600", async () => {
    const { kid } = await generateReceiverKey(db.pool, secrets, T0);
    const st = statSync(join(secrets, "receiver", `${kid}.json`));
    expect(st.mode & 0o777).toBe(0o600);
  });

  test("API05_unknown_kid_not_resolved", async () => {
    await generateReceiverKey(db.pool, secrets, T0);
    expect(await resolveDecryptionKey(db.pool, secrets, "rx-nope", T0)).toBeNull();
  });

  test("API06_rotation_window", async () => {
    const { kid: old } = await generateReceiverKey(db.pool, secrets, T0);
    const { newKid, retiringKid } = await rotate(db.pool, secrets, later(1000), 60_000);
    expect(retiringKid).toBe(old);
    expect(await resolveDecryptionKey(db.pool, secrets, newKid, later(2000))).not.toBeNull();
    expect(await resolveDecryptionKey(db.pool, secrets, old, later(30_000))).not.toBeNull();
    expect(await resolveDecryptionKey(db.pool, secrets, old, later(61_001))).toBeNull();
  });

  test("no_active_key_503", async () => {
    const cfg = loadConfig();
    const app = buildApp({ cfg, client: makeClient(cfg), db: db.pool, now: () => T0 });
    const r = await app.inject({ method: "GET", url: "/receiver-key" });
    await app.close();
    expect(r.statusCode).toBe(503);
    expect(r.json().code).toBe("TEMPORARILY_UNAVAILABLE");
  });

  // A `key_metadata` row can outlive its private half (volume kept, secrets directory lost): the API must not
  // publish a key it cannot decrypt with. Found by the in-stack e2e on a fresh worktree with the old DB volume.
  test("startup_keeps_a_usable_active_key", async () => {
    const { kid } = await generateReceiverKey(db.pool, secrets, T0);
    expect((await ensureActiveReceiverKey(db.pool, secrets, later(1000))).kid).toBe(kid);
  });

  test("startup_retires_an_active_key_whose_private_half_is_gone", async () => {
    const { kid } = await generateReceiverKey(db.pool, secrets, T0);
    rmSync(join(secrets, "receiver", `${kid}.json`));
    const events: Array<Record<string, unknown>> = [];
    const { kid: healed } = await ensureActiveReceiverKey(db.pool, secrets, later(1000), (o) => events.push(o));
    expect(healed).not.toBe(kid);
    expect(events).toEqual([{ event: "receiver_key_retired", kid, reason: "private_material_missing" }]);
    const row = await db.pool.query("SELECT status FROM key_metadata WHERE kid = $1", [kid]);
    expect(row.rows[0].status).toBe("retired");
    expect(await resolveDecryptionKey(db.pool, secrets, kid, later(2000))).toBeNull();
    expect(await resolveDecryptionKey(db.pool, secrets, healed, later(2000))).not.toBeNull();
  });
});
