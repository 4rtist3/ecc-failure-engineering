import { withTransaction, type Db } from "./pool.js";

/** Default retention for a terminal `rejected` order: 7 days after it was last touched. */
export const PRUNE_AFTER_SECS = 7 * 24 * 3600;
/** Rows deleted per pass, so one prune never takes a long lock on a big table. */
export const PRUNE_BATCH = 200;

/**
 * Delete `rejected` orders that have been terminal for longer than `olderThanSecs`, children first.
 *
 * `relay_jobs.order_id` and `transaction_attempts.order_id` reference `orders(id)` WITHOUT
 * `ON DELETE CASCADE` (0001_init.sql), so the attempts and the jobs must go before the order.
 *
 * Consequences, on purpose:
 * - the `(chain_id, router, order_hash)` key is freed, so the SAME signed order can be POSTed again
 *   later. That is not a bypass: `advanceReceived` re-reads the Router nonce and the block timestamp,
 *   so a re-submitted order is accepted only while its on-chain nonce still matches and its deadline
 *   has not passed — otherwise it is rejected again on the spot.
 * - those orders disappear from `GET /orders/:hash` (404) and from `GET /wallets/:address/orders`.
 *   Only `rejected` is pruned; every other status is kept.
 *
 * Returns the number of orders deleted.
 */
export async function pruneRejectedOrders(db: Db, opts: { olderThanSecs?: number; batch?: number } = {}): Promise<number> {
  const olderThanSecs = opts.olderThanSecs ?? PRUNE_AFTER_SECS;
  const batch = opts.batch ?? PRUNE_BATCH;
  return withTransaction(db, async (tx) => {
    // bigint ids stay the text Postgres returns: Number() would round an id above 2^53 and delete the wrong rows.
    const ids = (
      await tx.query(
        `SELECT id::bigint::text AS id FROM orders
          WHERE status = 'rejected' AND updated_at < now() - ($1::int * interval '1 second')
          ORDER BY id LIMIT $2 FOR UPDATE`,
        [olderThanSecs, batch],
      )
    ).rows.map((r) => r.id as string);
    if (ids.length === 0) return 0;
    await tx.query("DELETE FROM transaction_attempts WHERE order_id = ANY($1::bigint[])", [ids]);
    await tx.query("DELETE FROM relay_jobs WHERE order_id = ANY($1::bigint[])", [ids]);
    const del = await tx.query("DELETE FROM orders WHERE id = ANY($1::bigint[]) AND status = 'rejected'", [ids]);
    return del.rowCount ?? 0;
  });
}
