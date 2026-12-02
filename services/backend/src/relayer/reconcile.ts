import type { AppConfig } from "../config.js";
import { transition } from "../db/orders.js";
import type { Db } from "../db/pool.js";
import type { RelayRpc } from "./rpc.js";
import { onExpectedChain } from "./worker.js";

/**
 * Settle submitted / pending_unknown orders from chain facts only:
 * - RPC not on the manifest's chain → do nothing (never replay old txs onto a reset chain);
 * - attempt signed for another genesis → rejected (chain_reset), never re-sent;
 * - receipt → confirmed | reverted (+ amountOut from the SwapExecuted log);
 * - tx unknown and its gasNonce unused → re-send the same raw tx;
 * - tx unknown and its gasNonce consumed by something else → rejected (dropped);
 * - any RPC error → leave the status as is.
 * Returns how many orders changed.
 */
export async function reconcile(deps: { db: Db; rpc: RelayRpc; cfg: AppConfig }): Promise<number> {
  const { db, rpc, cfg } = deps;
  if (!(await onExpectedChain(rpc, cfg))) return 0;
  const genesis = cfg.genesisHash.toLowerCase();
  const rows = (
    await db.query(
      `SELECT o.id::int AS id, a.tx_hash AS "txHash", a.raw_tx AS raw, a.gas_nonce::int AS "gasNonce", a.genesis_hash AS genesis
       FROM orders o JOIN LATERAL (
         SELECT tx_hash, raw_tx, gas_nonce, genesis_hash FROM transaction_attempts WHERE order_id = o.id ORDER BY id DESC LIMIT 1
       ) a ON true
       WHERE o.status IN ('submitted', 'pending_unknown')
       ORDER BY a.gas_nonce`,
    )
  ).rows;
  let changed = 0;
  const settle = async (id: number, to: "confirmed" | "reverted", txHash: string, amountOut?: bigint) => {
    if (await transition(db, id, ["submitted", "pending_unknown"], to, to === "reverted" ? "transaction reverted on chain" : undefined)) changed++;
    await db.query("UPDATE transaction_attempts SET status = 'mined' WHERE tx_hash = $1", [txHash]);
    if (amountOut !== undefined) await db.query("UPDATE orders SET amount_out = $2 WHERE id = $1", [id, amountOut.toString()]);
  };
  for (const r of rows) {
    if (r.genesis !== genesis) {
      if (await transition(db, r.id, ["submitted", "pending_unknown"], "rejected", "chain_reset: signed for a previous chain; resubmit the order")) changed++;
      continue;
    }
    try {
      const receipt = await rpc.getTransactionReceipt(r.txHash);
      if (receipt) {
        await settle(r.id, receipt.status === "success" ? "confirmed" : "reverted", r.txHash, receipt.amountOut);
        continue;
      }
      if (await rpc.isKnownTransaction(r.txHash)) continue; // in the mempool: wait
      if ((await rpc.getTransactionCount("latest")) <= r.gasNonce) {
        await rpc.sendRawTransaction(r.raw);
        await db.query("UPDATE transaction_attempts SET status = 'broadcast' WHERE tx_hash = $1", [r.txHash]);
        const after = await rpc.getTransactionReceipt(r.txHash);
        if (after) await settle(r.id, after.status === "success" ? "confirmed" : "reverted", r.txHash, after.amountOut);
        else if (await transition(db, r.id, ["pending_unknown"], "submitted")) changed++;
      } else {
        await db.query("UPDATE transaction_attempts SET status = 'dropped' WHERE tx_hash = $1", [r.txHash]);
        if (await transition(db, r.id, ["submitted", "pending_unknown"], "rejected", "dropped: relay transaction was replaced or lost; resubmit the order")) changed++;
      }
    } catch {
      // RPC down or flaky: keep the current status and try again on the next pass
    }
  }
  return changed;
}
