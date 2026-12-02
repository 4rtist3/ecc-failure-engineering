import pg from "pg";

export const DEFAULT_DATABASE_URL = "postgres://ecclab:ecclab@127.0.0.1:55432/ecclab";

/** Pool bound to one schema (search_path) so tests and profiles can be isolated. */
export function createPool(url?: string, schema?: string): pg.Pool {
  return new pg.Pool({
    connectionString: url ?? process.env.DATABASE_URL ?? DEFAULT_DATABASE_URL,
    options: schema ? `-c search_path=${schema}` : undefined,
    max: 10,
  });
}

export type Db = pg.Pool | pg.PoolClient;
