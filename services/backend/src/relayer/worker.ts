import type { Hex } from "viem";
import type { AppConfig } from "../config.js";
import { claim, complete, fail } from "../db/jobs.js";
import { getOrderById, transition } from "../db/orders.js";
import type { Db } from "../db/pool.js";
import type { SignedOrder } from "../orders/validate.js";
import type { RelayRpc } from "./rpc.js";

export interface WorkerDeps {
  db: Db;
  rpc: RelayRpc;
  cfg: AppConfig;
  workerId: string;
  leaseMs: number;
  /** test-only crash injection points */
  crashAt?: "after_claim" | "after_persist";
}

export const RELAYER_LOCK_ID = 42001;

/** Session-level advisory lock: only one relayer may sign with the gas key at a time (OPS10). */
export async function acquireSingleton(db: Db): Promise<boolean> {
  const r = await db.query("SELECT pg_try_advisory_lock($1) AS ok", [RELAYER_LOCK_ID]);
  return r.rows[0].ok === true;
}

export function toSignedOrder(payload: any): { order: SignedOrder; signature: Hex } {
  const o = payload.order;
  return {
    order: {
      owner: o.owner, tokenIn: o.tokenIn, tokenOut: o.tokenOut, amountIn: BigInt(o.amountIn),
      minAmountOut: BigInt(o.minAmountOut), recipient: o.recipient, nonce: BigInt(o.nonce), deadline: BigInt(o.deadline),
    },
    signature: payload.signature,
  };
}

const crash = () => {
  throw new Error("injected crash");
};

/**
 * One relay step: claim → (reuse persisted attempt | simulate → sign → persist) → broadcast.
 * The signed raw tx is stored before broadcast so a restart re-sends the same tx, same gasNonce.
 */
export async function runOnce(deps: WorkerDeps): Promise<"idle" | "submitted" | "rejected" | "pending_unknown"> {
  const { db, rpc, cfg } = deps;
  const job = await claim(db, deps.workerId, deps.leaseMs);
  if (!job) return "idle";
  if (deps.crashAt === "after_claim") crash();
  const row = await getOrderById(db, job.orderId);
  if (!row || row.status !== "validated") {
    await complete(db, job.id);
    return "idle";
  }
  const { order, signature } = toSignedOrder(row.payload);

  const existing = await db.query(
    "SELECT tx_hash, raw_tx FROM transaction_attempts WHERE order_id = $1 ORDER BY id DESC LIMIT 1",
    [row.id],
  );
  let raw: Hex;
  let hash: Hex;
  if (existing.rowCount) {
    ({ raw_tx: raw, tx_hash: hash } = existing.rows[0]);
  } else {
    const sim = await rpc.simulate(order, signature);
    if (!sim.ok) {
      await transition(db, row.id, ["validated"], "rejected", `simulation: ${sim.reason}`);
      await fail(db, job.id, sim.reason);
      return "rejected";
    }
    const gasNonce = await rpc.getTransactionCount("pending");
    ({ raw, hash } = await rpc.signTransaction(order, signature, gasNonce));
    await db.query(
      `INSERT INTO transaction_attempts (order_id, chain_id, tx_hash, gas_nonce, sender, raw_tx) VALUES ($1, $2, $3, $4, $5, $6)`,
      [row.id, cfg.chainId, hash, gasNonce, rpc.sender.toLowerCase(), raw],
    );
    await db.query("UPDATE orders SET tx_hash = $2, updated_at = now() WHERE id = $1", [row.id, hash]);
    if (deps.crashAt === "after_persist") crash();
  }

  try {
    await rpc.sendRawTransaction(raw);
  } catch {
    await transition(db, row.id, ["validated"], "pending_unknown", "broadcast outcome unknown");
    await complete(db, job.id);
    return "pending_unknown";
  }
  await db.query("UPDATE transaction_attempts SET status = 'broadcast' WHERE tx_hash = $1", [hash]);
  await transition(db, row.id, ["validated"], "submitted");
  await complete(db, job.id);
  return "submitted";
}
