import type { Db } from "./pool.js";

export interface Job {
  id: number;
  orderId: number;
  leaseOwner: string;
  retries: number;
}

/** At most one active (queued/leased) job per order, enforced by a partial unique index. */
export async function enqueue(db: Db, orderId: number | string): Promise<void> {
  await db.query(`INSERT INTO relay_jobs (order_id) VALUES ($1) ON CONFLICT DO NOTHING`, [orderId]);
}

/** Lease the oldest queued job, or one whose lease expired. SKIP LOCKED keeps concurrent claimers apart. */
export async function claim(db: Db, workerId: string, leaseMs: number): Promise<Job | null> {
  const r = await db.query(
    `UPDATE relay_jobs SET state = 'leased', lease_owner = $1,
            lease_expires_at = now() + ($2::int * interval '1 millisecond'),
            retries = retries + CASE WHEN state = 'leased' THEN 1 ELSE 0 END
     WHERE id = (
       SELECT id FROM relay_jobs
       WHERE state = 'queued' OR (state = 'leased' AND lease_expires_at < now())
       ORDER BY id
       FOR UPDATE SKIP LOCKED
       LIMIT 1
     )
     RETURNING id::bigint AS id, order_id::bigint AS "orderId", lease_owner AS "leaseOwner", retries`,
    [workerId, leaseMs],
  );
  const row = r.rows[0];
  // bigint comes back as text: convert once, here, so every caller keeps a plain number.
  return row ? { id: Number(row.id), orderId: Number(row.orderId), leaseOwner: row.leaseOwner, retries: row.retries } : null;
}

/**
 * Close a job the caller still holds the lease of. `claim` deliberately re-claims an expired lease, so a worker
 * can outlive its own lease: without the `lease_owner`/`state` guard a slow worker would overwrite the state and
 * `last_error` of a job another worker has taken over. Returns false when the lease was lost (nothing written).
 */
export async function complete(db: Db, jobId: number, leaseOwner: string): Promise<boolean> {
  const r = await db.query(
    `UPDATE relay_jobs SET state = 'done', lease_owner = NULL, lease_expires_at = NULL
     WHERE id = $1 AND lease_owner = $2 AND state = 'leased'`,
    [jobId, leaseOwner],
  );
  return r.rowCount === 1;
}

/** Same lease guard as `complete`: false (nothing written) when the job is no longer this worker's. */
export async function fail(db: Db, jobId: number, reason: string, leaseOwner: string): Promise<boolean> {
  const r = await db.query(
    `UPDATE relay_jobs SET state = 'failed', last_error = $2, lease_expires_at = NULL
     WHERE id = $1 AND lease_owner = $3 AND state = 'leased'`,
    [jobId, reason, leaseOwner],
  );
  return r.rowCount === 1;
}
