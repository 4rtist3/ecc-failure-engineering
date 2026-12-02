import type { Db } from "./pool.js";

export type OrderStatus = "received" | "validated" | "submitted" | "pending_unknown" | "confirmed" | "reverted" | "rejected";

export interface NewOrder {
  chainId: number;
  router: string;
  orderHash: string;
  owner: string;
  orderNonce: string;
  payload: unknown;
}

export interface OrderRow {
  id: number;
  chainId: number;
  router: string;
  orderHash: string;
  owner: string;
  orderNonce: string;
  payload: any;
  status: OrderStatus;
  reason: string | null;
  txHash: string | null;
  amountOut: string | null;
  createdAt: Date;
  updatedAt: Date;
  /** created_at in microseconds since epoch (Postgres precision; JS Date keeps only ms) */
  createdAtUs: string;
}

const COLS = `id::int, chain_id AS "chainId", router, order_hash AS "orderHash", owner, order_nonce::text AS "orderNonce",
  payload, status, reason, tx_hash AS "txHash", amount_out::text AS "amountOut", created_at AS "createdAt", updated_at AS "updatedAt",
  (extract(epoch FROM created_at) * 1000000)::bigint::text AS "createdAtUs"`;

/** Idempotent insert keyed by (chain, router, orderHash). Returns the existing row when present. */
export async function insertOrder(db: Db, o: NewOrder): Promise<{ id: number; inserted: boolean; status: OrderStatus }> {
  const ins = await db.query(
    `INSERT INTO orders (chain_id, router, order_hash, owner, order_nonce, payload)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT (chain_id, router, order_hash) DO NOTHING
     RETURNING id::int, status`,
    [o.chainId, o.router.toLowerCase(), o.orderHash.toLowerCase(), o.owner.toLowerCase(), o.orderNonce, JSON.stringify(o.payload)],
  );
  if (ins.rowCount) return { id: ins.rows[0].id, inserted: true, status: ins.rows[0].status };
  const ex = await getOrderByHash(db, o.chainId, o.router, o.orderHash);
  if (!ex) throw new Error("order vanished after conflict");
  return { id: ex.id, inserted: false, status: ex.status };
}

/** Compare-and-set status transition; false when the order is not in one of `from`. */
export async function transition(db: Db, id: number, from: OrderStatus[], to: OrderStatus, reason?: string): Promise<boolean> {
  const r = await db.query(
    `UPDATE orders SET status = $3, reason = COALESCE($4, reason), updated_at = now()
     WHERE id = $1 AND status = ANY($2::text[])`,
    [id, from, to, reason ?? null],
  );
  return r.rowCount === 1;
}

export async function getOrderByHash(db: Db, chainId: number, router: string, hash: string): Promise<OrderRow | null> {
  const r = await db.query(`SELECT ${COLS} FROM orders WHERE chain_id = $1 AND router = $2 AND order_hash = $3`, [
    chainId,
    router.toLowerCase(),
    hash.toLowerCase(),
  ]);
  return r.rows[0] ?? null;
}

export async function getOrderById(db: Db, id: number): Promise<OrderRow | null> {
  const r = await db.query(`SELECT ${COLS} FROM orders WHERE id = $1`, [id]);
  return r.rows[0] ?? null;
}

/** Keyset page by (created_at, id) DESC for one owner. */
export async function listByOwner(
  db: Db,
  owner: string,
  cursor: { createdAtUs: string; id: number } | null,
  limit: number,
): Promise<OrderRow[]> {
  const params: unknown[] = [owner.toLowerCase(), limit];
  let where = "lower(owner) = $1";
  if (cursor) {
    params.push(cursor.createdAtUs, cursor.id);
    where += " AND ((extract(epoch FROM created_at) * 1000000)::bigint, id) < ($3::bigint, $4::bigint)";
  }
  const r = await db.query(`SELECT ${COLS} FROM orders WHERE ${where} ORDER BY created_at DESC, id DESC LIMIT $2`, params);
  return r.rows;
}
