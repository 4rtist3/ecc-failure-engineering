import { parseTransaction, type PublicClient } from "viem";
import type { AppConfig } from "../config.js";
import { transition } from "../db/orders.js";
import { withTransaction, type Db } from "../db/pool.js";
import type { Receipt, RelayRpc } from "./rpc.js";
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
 * - tx unknown and its gasNonce consumed → first look for a receipt among the attempts this one
 *   replaced (the node may have re-learned the original, or a reorg brought its block back): the
 *   order settles from the attempt that actually mined; only when none of them mined is it rejected
 *   (dropped);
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
  /** tx hashes of the attempts this one replaced on the same genesis, oldest first */
  olderHashes: string[];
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
  // bigint ids come back as text (no type parser is installed): convert at the row boundary, once.
  const rows: PendingRow[] = (
    await db.query(
      `SELECT o.id::bigint AS id, o.payload, a.id::bigint AS "attemptId", a.tx_hash AS "txHash", a.raw_tx AS raw,
              a.gas_nonce::int AS "gasNonce", a.genesis_hash AS genesis, a.rebroadcasts::int AS rebroadcasts,
              a.gas_price::text AS "gasPrice",
              COALESCE(older.hashes, ARRAY[]::text[]) AS "olderHashes"
       FROM orders o JOIN LATERAL (
         SELECT id, tx_hash, raw_tx, gas_nonce, genesis_hash, rebroadcasts, gas_price
         FROM transaction_attempts WHERE order_id = o.id ORDER BY id DESC LIMIT 1
       ) a ON true
       LEFT JOIN LATERAL (
         SELECT array_agg(t.tx_hash ORDER BY t.id) AS hashes
         FROM transaction_attempts t
         WHERE t.order_id = o.id AND t.id < a.id AND t.genesis_hash = a.genesis_hash
       ) older ON true
       WHERE o.status IN ('submitted', 'pending_unknown')
       ORDER BY a.gas_nonce`,
    )
  ).rows.map((r) => ({ ...r, id: Number(r.id), attemptId: Number(r.attemptId) }));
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
        continue;
      }
      // The nonce is spent — but not necessarily by something else: an attempt this one replaced may
      // have landed after the replacement was written (the node re-learned the original, or a reorg
      // brought its block back). Settle from the attempt that actually mined before giving up.
      const mined = await findMined(rpc, r.olderHashes);
      if (mined) {
        if (await settle(r.id, mined.receipt.status === "success" ? "confirmed" : "reverted", mined.hash, mined.receipt.amountOut)) changed++;
        continue;
      }
      changed += await giveUp(deps, r, "dropped: the relayer's gas nonce was used by another transaction; sign a new order");
    } catch {
      // RPC down or flaky: keep the current status and try again on the next pass
    }
  }
  return changed;
}

/**
 * Receipt found: move the order to its chain truth, mark the attempt that mined and record amountOut —
 * in ONE transaction, so a crash can never leave a terminal order whose attempt is still `broadcast`
 * or whose amountOut is missing (the next pass no longer selects a terminal order).
 * Every other attempt of the order shares the mined attempt's gas nonce and can never land, so it
 * becomes `dropped` (which is also what releases the nonce in the unique index). True when the order moved;
 * when it did not (it is no longer settleable) NOTHING is written — an attempt must not be marked `dropped`,
 * which would release a gas nonce that may still be in flight.
 */
async function settleAttempt(
  deps: Deps,
  id: number,
  to: "confirmed" | "reverted",
  txHash: string,
  amountOut?: bigint,
): Promise<boolean> {
  const moved = await withTransaction(deps.db, async (tx) => {
    const ok = await transition(tx, id, ["submitted", "pending_unknown"], to, to === "reverted" ? "transaction reverted on chain" : undefined);
    if (!ok) return false;
    // The hash that mined is the order's tx (an attempt this one replaced may be the one that landed).
    await tx.query("UPDATE orders SET tx_hash = $2, amount_out = COALESCE($3, amount_out) WHERE id = $1", [
      id,
      txHash,
      amountOut === undefined ? null : amountOut.toString(),
    ]);
    await tx.query(
      "UPDATE transaction_attempts SET status = CASE WHEN tx_hash = $2 THEN 'mined' ELSE 'dropped' END WHERE order_id = $1 AND status <> 'mined'",
      [id, txHash],
    );
    return true;
  });
  if (moved) deps.telemetry?.record({ event: "tx_settled", tx_hash: txHash, status: to, test_result: to });
  return moved;
}

/** The order will not be relayed again: it is rejected and every attempt of it is `dropped`, atomically. 1 when it moved.
 *
 * Nothing is written when the order did not move: marking an attempt `dropped` releases a gas nonce that may still
 * be in flight (the invariant `settleAttempt` keeps, and migration 0005's unique index relies on). */
async function giveUp(deps: Deps, r: PendingRow, reason: string): Promise<number> {
  const moved = await withTransaction(deps.db, async (tx) => {
    const ok = await transition(tx, r.id, ["submitted", "pending_unknown"], "rejected", reason);
    if (!ok) return false;
    await tx.query("UPDATE transaction_attempts SET status = 'dropped' WHERE order_id = $1 AND status <> 'mined'", [r.id]);
    return true;
  });
  return moved ? 1 : 0;
}

/** The first of `hashes` (oldest first) the chain has a receipt for, or null. */
async function findMined(rpc: RelayRpc, hashes: string[]): Promise<{ hash: string; receipt: Receipt } | null> {
  for (const hash of hashes) {
    const receipt = await rpc.getTransactionReceipt(hash as `0x${string}`);
    if (receipt) return { hash, receipt };
  }
  return null;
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
    const given = await giveUp(deps, r, `dropped: relay transaction lost after ${MAX_REBROADCASTS} fee-bumped rebroadcasts; sign a new order`);
    deps.telemetry?.record({ event: "tx_rebroadcast_exhausted", order_id: r.id, tx_hash: r.txHash, rebroadcasts: r.rebroadcasts });
    return given;
  }
  const { order, signature } = toSignedOrder(r.payload);
  // Prefer the fee recorded at signing time; fall back to the raw tx for rows written before 0004.
  const previous = r.gasPrice !== null ? BigInt(r.gasPrice) : (parseTransaction(r.raw).gasPrice ?? 0n);
  const gasPrice = bumpFee(previous);
  const { raw, hash } = await rpc.signTransaction(order, signature, r.gasNonce, gasPrice);
  // The replacement row, the attempt it replaces and the order's tx_hash are ONE write: a crash between
  // them would leave a signed tx the order row does not know about (or a nonce reserved twice).
  const attemptId = await withTransaction(db, async (tx) => {
    const ins = await tx.query(
      `INSERT INTO transaction_attempts (order_id, chain_id, genesis_hash, tx_hash, gas_nonce, sender, raw_tx, status, replaces_id, rebroadcasts, gas_price)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'signed', $8, $9, $10) RETURNING id::bigint AS id`,
      [r.id, cfg.chainId, cfg.genesisHash.toLowerCase(), hash, r.gasNonce, rpc.sender.toLowerCase(), raw, r.attemptId, r.rebroadcasts + 1, gasPrice.toString()],
    );
    await tx.query("UPDATE transaction_attempts SET status = 'dropped' WHERE id = $1", [r.attemptId]);
    await tx.query("UPDATE orders SET tx_hash = $2, updated_at = now() WHERE id = $1 AND status IN ('submitted', 'pending_unknown')", [r.id, hash]);
    return Number(ins.rows[0].id);
  });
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
      `SELECT id::bigint AS id, payload FROM orders
       WHERE status = 'received' AND updated_at < now() - ($1::int * interval '1 second')
       ORDER BY id`,
      [olderThanSecs],
    )
  ).rows.map((r) => ({ ...r, id: Number(r.id) }));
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
