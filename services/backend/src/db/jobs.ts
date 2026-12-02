import type { Db } from "./pool.js";

export interface Job {
  id: number;
  orderId: number;
  leaseOwner: string;
  retries: number;
}

/** At most one active (queued/leased) job per order, enforced by a partial unique index. */
export async function enqueue(db: Db, orderId: number): Promise<void> {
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
     RETURNING id::int, order_id::int AS "orderId", lease_owner AS "leaseOwner", retries`,
    [workerId, leaseMs],
  );
  return r.rows[0] ?? null;
}

export async function complete(db: Db, jobId: number): Promise<void> {
  await db.query(`UPDATE relay_jobs SET state = 'done', lease_owner = NULL, lease_expires_at = NULL WHERE id = $1`, [jobId]);
}

export async function fail(db: Db, jobId: number, reason: string): Promise<void> {
  await db.query(`UPDATE relay_jobs SET state = 'failed', last_error = $2, lease_expires_at = NULL WHERE id = $1`, [jobId, reason]);
}
