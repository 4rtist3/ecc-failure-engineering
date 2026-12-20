import pg from "pg";

export const DEFAULT_DATABASE_URL = "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab";

/** Pool bound to one schema (search_path) so tests and profiles can be isolated. */
export function createPool(url?: string, schema?: string): pg.Pool {
  if (schema !== undefined && !/^[a-z_][a-z0-9_]{0,62}$/.test(schema)) throw new Error("invalid schema name");
  return new pg.Pool({
    connectionString: url ?? process.env.DATABASE_URL ?? DEFAULT_DATABASE_URL,
    options: schema ? `-c search_path=${schema}` : undefined,
    max: 10,
  });
}

export type Db = pg.Pool | pg.PoolClient;

/** Run fn inside one transaction (a fresh client when given a Pool, the same client otherwise). */
export async function withTransaction<T>(db: Db, fn: (tx: pg.PoolClient) => Promise<T>): Promise<T> {
  const owned = db instanceof pg.Pool;
  const client = owned ? await (db as pg.Pool).connect() : (db as pg.PoolClient);
  try {
    await client.query("BEGIN");
    const out = await fn(client);
    await client.query("COMMIT");
    return out;
  } catch (err) {
    // A dropped connection rejects ROLLBACK too: the caller must still see the original error, not that one.
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    if (owned) client.release();
  }
}
