import { parseTransaction, type PublicClient } from "viem";
import type { AppConfig } from "../config.js";
import { transition } from "../db/orders.js";
import type { Db } from "../db/pool.js";
import type { RelayRpc } from "./rpc.js";
import type { Telemetry } from "../telemetry.js";
import { advanceReceived } from "../orders/service.js";
import { onExpectedChain, toSignedOrder } from "./worker.js";

/**
 * Settle submitted / pending_unknown orders from chain facts only:
 * - RPC not on the manifest's chain → do nothing (never replay old txs onto a reset chain);
 * - attempt signed for another genesis → rejected (chain_reset), never re-sent;
 * - receipt → confirmed | reverted (+ amountOut from the SwapExecuted log);
 * - tx unknown and its gasNonce unused → sign a REPLACEMENT attempt at the same gasNonce with a
 *   bumped fee and record it with `replaces_id` (M4); after MAX_REBROADCASTS replacements the order
 *   is rejected instead of being re-sent forever;
 * - tx unknown and its gasNonce consumed by something else → rejected (dropped);
 * - any RPC error → leave the status as is;
 * - `received` for longer than `stuckReceivedSecs` (the API's early chain check hit an RPC error and nobody
 *   resubmitted) → re-run that check: validated + job, rejected, or stay received (re-touched so it is retried
 *   every N seconds, not every pass). Needs `client`; skipped without it.
 * Returns how many orders changed.
 */
export const STUCK_RECEIVED_SECS = 30;

/** A lost relay tx is replaced at most this many times before the order is given up (M4). */
export const MAX_REBROADCASTS = 3;
/** Each replacement costs this much more than the fee it replaces. */
export const FEE_BUMP_PERCENT = 25n;

/** Strictly greater than `previous`, even for tiny fees (the +1 also covers the integer division). */
export function bumpFee(previous: bigint): bigint {
  return (previous * (100n + FEE_BUMP_PERCENT)) / 100n + 1n;
}

interface PendingRow {
  id: number;
  payload: any;
  attemptId: number;
  txHash: `0x${string}`;
  raw: `0x${string}`;
  gasNonce: number;
  genesis: string;
  rebroadcasts: number;
  gasPrice: string | null;
}

interface Deps {
  db: Db;
  rpc: RelayRpc;
  cfg: AppConfig;
  telemetry?: Telemetry;
}

export async function reconcile(deps: { db: Db; rpc: RelayRpc; cfg: AppConfig; client?: PublicClient; stuckReceivedSecs?: number; telemetry?: Telemetry }): Promise<number> {
  const { db, rpc, cfg } = deps;
  if (!(await onExpectedChain(rpc, cfg))) return 0;
  const genesis = cfg.genesisHash.toLowerCase();
  const rows: PendingRow[] = (
    await db.query(
      `SELECT o.id::int AS id, o.payload, a.id::int AS "attemptId", a.tx_hash AS "txHash", a.raw_tx AS raw,
              a.gas_nonce::int AS "gasNonce", a.genesis_hash AS genesis, a.rebroadcasts::int AS rebroadcasts,
              a.gas_price::text AS "gasPrice"
       FROM orders o JOIN LATERAL (
         SELECT id, tx_hash, raw_tx, gas_nonce, genesis_hash, rebroadcasts, gas_price
         FROM transaction_attempts WHERE order_id = o.id ORDER BY id DESC LIMIT 1
       ) a ON true
       WHERE o.status IN ('submitted', 'pending_unknown')
       ORDER BY a.gas_nonce`,
    )
  ).rows;
  let changed = 0;
  if (deps.client) changed += await revisitStuckReceived({ db, cfg, client: deps.client, telemetry: deps.telemetry }, deps.stuckReceivedSecs ?? STUCK_RECEIVED_SECS);
  const settle = (id: number, to: "confirmed" | "reverted", txHash: string, amountOut?: bigint) => settleAttempt(deps, id, to, txHash, amountOut);
  for (const r of rows) {
    if (r.genesis !== genesis) {
      if (await transition(db, r.id, ["submitted", "pending_unknown"], "rejected", "chain_reset: signed for a previous chain; sign a new order")) changed++;
      continue;
    }
    try {
      const receipt = await rpc.getTransactionReceipt(r.txHash);
      if (receipt) {
        if (await settle(r.id, receipt.status === "success" ? "confirmed" : "reverted", r.txHash, receipt.amountOut)) changed++;
        continue;
      }
      if (await rpc.isKnownTransaction(r.txHash)) continue; // in the mempool: wait
      if ((await rpc.getTransactionCount("latest")) <= r.gasNonce) {
        changed += await replaceLostAttempt(deps, r, settle);
      } else {
        await db.query("UPDATE transaction_attempts SET status = 'dropped' WHERE tx_hash = $1", [r.txHash]);
        if (await transition(db, r.id, ["submitted", "pending_unknown"], "rejected", "dropped: the relayer's gas nonce was used by another transaction; sign a new order")) changed++;
      }
    } catch {
      // RPC down or flaky: keep the current status and try again on the next pass
    }
  }
  return changed;
}

/** Receipt found: move the order to its chain truth and mark the attempt mined. True when the order moved. */
async function settleAttempt(
  deps: Deps,
  id: number,
  to: "confirmed" | "reverted",
  txHash: string,
  amountOut?: bigint,
): Promise<boolean> {
  const moved = await transition(deps.db, id, ["submitted", "pending_unknown"], to, to === "reverted" ? "transaction reverted on chain" : undefined);
  if (moved) deps.telemetry?.record({ event: "tx_settled", tx_hash: txHash, status: to, test_result: to });
  await deps.db.query("UPDATE transaction_attempts SET status = 'mined' WHERE tx_hash = $1", [txHash]);
  if (amountOut !== undefined) await deps.db.query("UPDATE orders SET amount_out = $2 WHERE id = $1", [id, amountOut.toString()]);
  return moved;
}

/**
 * The node lost the tx and its gas nonce is still free. Re-sending the same raw tx forever is what
 * M4 forbids, so: give up after MAX_REBROADCASTS, otherwise sign a REPLACEMENT at the same gas nonce
 * with a bumped fee, persist it (replaces_id + rebroadcasts) BEFORE broadcasting, then broadcast.
 * The replacement row is exempt from transaction_attempts_gas_nonce_once because replaces_id is set.
 */
async function replaceLostAttempt(
  deps: Deps,
  r: PendingRow,
  settle: (id: number, to: "confirmed" | "reverted", txHash: string, amountOut?: bigint) => Promise<boolean>,
): Promise<number> {
  const { db, rpc, cfg } = deps;
  if (r.rebroadcasts >= MAX_REBROADCASTS) {
    await db.query("UPDATE transaction_attempts SET status = 'dropped' WHERE id = $1", [r.attemptId]);
    deps.telemetry?.record({ event: "tx_rebroadcast_exhausted", order_id: r.id, tx_hash: r.txHash, rebroadcasts: r.rebroadcasts });
    return (await transition(db, r.id, ["submitted", "pending_unknown"], "rejected",
      `dropped: relay transaction lost after ${MAX_REBROADCASTS} fee-bumped rebroadcasts; sign a new order`)) ? 1 : 0;
  }
  const { order, signature } = toSignedOrder(r.payload);
  // Prefer the fee recorded at signing time; fall back to the raw tx for rows written before 0004.
  const previous = r.gasPrice !== null ? BigInt(r.gasPrice) : (parseTransaction(r.raw).gasPrice ?? 0n);
  const gasPrice = bumpFee(previous);
  const { raw, hash } = await rpc.signTransaction(order, signature, r.gasNonce, gasPrice);
  const ins = await db.query(
    `INSERT INTO transaction_attempts (order_id, chain_id, genesis_hash, tx_hash, gas_nonce, sender, raw_tx, status, replaces_id, rebroadcasts, gas_price)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'signed', $8, $9, $10) RETURNING id::int AS id`,
    [r.id, cfg.chainId, cfg.genesisHash.toLowerCase(), hash, r.gasNonce, rpc.sender.toLowerCase(), raw, r.attemptId, r.rebroadcasts + 1, gasPrice.toString()],
  );
  const attemptId = ins.rows[0].id as number;
  await db.query("UPDATE transaction_attempts SET status = 'dropped' WHERE id = $1", [r.attemptId]);
  await db.query("UPDATE orders SET tx_hash = $2, updated_at = now() WHERE id = $1 AND status IN ('submitted', 'pending_unknown')", [r.id, hash]);
  await rpc.sendRawTransaction(raw);
  await db.query("UPDATE transaction_attempts SET status = 'broadcast' WHERE id = $1", [attemptId]);
  deps.telemetry?.record({ event: "tx_rebroadcast", order_id: r.id, tx_hash: hash, rebroadcasts: r.rebroadcasts + 1, gas_price: gasPrice.toString() });
  const after = await rpc.getTransactionReceipt(hash);
  if (after) return (await settle(r.id, after.status === "success" ? "confirmed" : "reverted", hash, after.amountOut)) ? 1 : 0;
  return (await transition(db, r.id, ["pending_unknown"], "submitted")) ? 1 : 0;
}

async function revisitStuckReceived(deps: { db: Db; cfg: AppConfig; client: PublicClient; telemetry?: Telemetry }, olderThanSecs: number): Promise<number> {
  const stuck = (
    await deps.db.query(
      `SELECT id::int AS id, payload FROM orders
       WHERE status = 'received' AND updated_at < now() - ($1::int * interval '1 second')
       ORDER BY id`,
      [olderThanSecs],
    )
  ).rows;
  let changed = 0;
  for (const r of stuck) {
    try {
      const o = r.payload.order;
      const out = await advanceReceived(deps, r.id, { owner: o.owner, nonce: BigInt(o.nonce), deadline: BigInt(o.deadline) });
      if (out.orderStatus === "received") await deps.db.query("UPDATE orders SET updated_at = now() WHERE id = $1 AND status = 'received'", [r.id]);
      else changed++;
    } catch (e) {
      // malformed stored payload or DB hiccup: leave it, next pass retries (but leave a trace, not a silent swallow)
      deps.telemetry?.record({ event: "revisit_received_failed", level: "warn", order_id: r.id, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return changed;
}
