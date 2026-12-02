import { randomBytes } from "node:crypto";
import pg from "pg";
import { createPool } from "../../src/db/pool.js";
import { migrate } from "../../src/db/migrate.js";

export async function freshDb() {
  const schema = `t_${randomBytes(6).toString("hex")}`;
  const admin = createPool();
  try {
    await admin.query(`CREATE SCHEMA ${schema}`);
  } catch (err) {
    await admin.end();
    throw new Error(`PostgreSQL not reachable on 127.0.0.1:55432 — run "make db-up" first (${(err as Error).message})`);
  }
  await admin.end();
  const pool = createPool(undefined, schema);
  await migrate(pool);
  return {
    pool,
    schema,
    async close() {
      await pool.end();
      const a = createPool();
      await a.query(`DROP SCHEMA ${schema} CASCADE`);
      await a.end();
    },
  };
}

export type TestDb = Awaited<ReturnType<typeof freshDb>>;
export type { pg };
