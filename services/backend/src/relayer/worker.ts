import type { Hex } from "viem";
import type { AppConfig } from "../config.js";
import { claim, complete, fail } from "../db/jobs.js";
import { getOrderById, transition } from "../db/orders.js";
import { withTransaction, type Db } from "../db/pool.js";
import type { SignedOrder } from "../orders/validate.js";
import type { RelayRpc } from "./rpc.js";

export interface WorkerDeps {
  db: Db;
  rpc: RelayRpc;
  cfg: AppConfig;
  workerId: string;
  leaseMs: number;
  /** test-only crash injection points */
  crashAt?: "after_claim" | "mid_persist" | "after_persist";
}

export const RELAYER_LOCK_ID = 42001;
export const MAX_RETRIES = 5;

/** Session-level advisory lock: only one relayer may sign with the gas key at a time (OPS10). */
export async function acquireSingleton(db: Db): Promise<boolean> {
  const r = await db.query("SELECT pg_try_advisory_lock($1) AS ok", [RELAYER_LOCK_ID]);
  return r.rows[0].ok === true;
}

/** True only when the RPC serves the chain described by the deployment manifest (API12: never sign/send to the wrong chain). */
export async function onExpectedChain(rpc: RelayRpc, cfg: AppConfig): Promise<boolean> {
  try {
    return !!cfg.genesisHash && (await rpc.getGenesisHash()).toLowerCase() === cfg.genesisHash.toLowerCase();
  } catch {
    return false;
  }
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

/** Next gas nonce: never below the node's pending count nor reusing one of our unresolved attempts (review I3). */
async function allocateGasNonce(deps: WorkerDeps): Promise<number> {
  const pending = await deps.rpc.getTransactionCount("pending");
  const r = await deps.db.query(
    `SELECT max(a.gas_nonce)::int AS n FROM transaction_attempts a JOIN orders o ON o.id = a.order_id
     WHERE a.chain_id = $1 AND a.genesis_hash = $2 AND a.sender = $3
       AND o.status IN ('validated', 'submitted', 'pending_unknown')`,
    [deps.cfg.chainId, deps.cfg.genesisHash.toLowerCase(), deps.rpc.sender.toLowerCase()],
  );
  return r.rows[0].n === null ? pending : Math.max(pending, r.rows[0].n + 1);
}

/**
 * One relay step: chain guard → claim → retry cap → (reuse persisted attempt | simulate → sign → persist) → broadcast.
 * The signed raw tx is stored before broadcast (attempt row + orders.tx_hash in ONE transaction) so a
 * restart re-sends the same tx, same gasNonce.
 */
export async function runOnce(deps: WorkerDeps): Promise<"idle" | "submitted" | "rejected" | "pending_unknown" | "wrong_chain"> {
  const { db, rpc, cfg } = deps;
  if (!(await onExpectedChain(rpc, cfg))) return "wrong_chain";
  const job = await claim(db, deps.workerId, deps.leaseMs);
  if (!job) return "idle";
  if (deps.crashAt === "after_claim") crash();
  const row = await getOrderById(db, job.orderId);
  if (!row || row.status !== "validated") {
    // complete/fail return false when this worker no longer holds the lease (it expired and another worker
    // re-claimed the job): the job is then left to its new owner, which is exactly what must happen.
    await complete(db, job.id, deps.workerId);
    return "idle";
  }
  const existing = await db.query(
    "SELECT tx_hash, raw_tx FROM transaction_attempts WHERE order_id = $1 AND genesis_hash = $2 ORDER BY id DESC LIMIT 1",
    [row.id, cfg.genesisHash.toLowerCase()],
  );
  if (job.retries >= MAX_RETRIES) {
    if (existing.rowCount) {
      // A job counter can only give up on an order that never reached the signing step. Once an attempt
      // exists its transaction may be in flight, so the order goes to `pending_unknown` and reconcile
      // settles it from chain facts (receipt, fee-bumped replacement, or `dropped`) — instead of calling
      // it `rejected` while the swap can still land, and instead of leaking the gas nonce the attempt holds.
      await transition(db, row.id, ["validated"], "pending_unknown", "relay retries exhausted after a signed attempt; settled from the chain");
      await complete(db, job.id, deps.workerId);
      return "pending_unknown";
    }
    await transition(db, row.id, ["validated"], "rejected", `relay retries exhausted (${job.retries})`);
    await fail(db, job.id, "retries exhausted", deps.workerId);
    return "rejected";
  }
  const { order, signature } = toSignedOrder(row.payload);

  let raw: Hex;
  let hash: Hex;
  if (existing.rowCount) {
    ({ raw_tx: raw, tx_hash: hash } = existing.rows[0]);
  } else {
    const sim = await rpc.simulate(order, signature);
    if (!sim.ok) {
      await transition(db, row.id, ["validated"], "rejected", `simulation: ${sim.reason}`);
      await fail(db, job.id, sim.reason, deps.workerId);
      return "rejected";
    }
    const gasNonce = await allocateGasNonce(deps);
    const signed = await rpc.signTransaction(order, signature, gasNonce);
    raw = signed.raw;
    hash = signed.hash;
    // One transaction: the attempt row and the order's tx_hash must appear together or not at all.
    // A crash between the two writes (mid_persist) rolls both back, so a restart re-signs instead of
    // broadcasting a tx the order row does not know about.
    await withTransaction(db, async (tx) => {
      await tx.query(
        `INSERT INTO transaction_attempts (order_id, chain_id, genesis_hash, tx_hash, gas_nonce, sender, raw_tx, gas_price)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
        [row.id, cfg.chainId, cfg.genesisHash.toLowerCase(), hash, gasNonce, rpc.sender.toLowerCase(), raw, signed.gasPrice.toString()],
      );
      if (deps.crashAt === "mid_persist") crash();
      await tx.query("UPDATE orders SET tx_hash = $2, updated_at = now() WHERE id = $1", [row.id, hash]);
    });
    if (deps.crashAt === "after_persist") crash();
  }

  try {
    await rpc.sendRawTransaction(raw);
  } catch {
    await transition(db, row.id, ["validated"], "pending_unknown", "broadcast outcome unknown");
    await complete(db, job.id, deps.workerId);
    return "pending_unknown";
  }
  await db.query("UPDATE transaction_attempts SET status = 'broadcast' WHERE tx_hash = $1", [hash]);
  await transition(db, row.id, ["validated"], "submitted");
  await complete(db, job.id, deps.workerId);
  return "submitted";
}
