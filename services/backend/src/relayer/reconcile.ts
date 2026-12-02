import { transition } from "../db/orders.js";
import type { WorkerDeps } from "./worker.js";

/**
 * Settle submitted / pending_unknown orders from chain facts only:
 * receipt → confirmed | reverted; tx unknown to the node and its gasNonce unused → re-send the same raw tx;
 * any RPC error → leave the status as is (no guessing). Returns how many orders changed.
 */
export async function reconcile(deps: Pick<WorkerDeps, "db" | "rpc">): Promise<number> {
  const { db, rpc } = deps;
  const rows = (
    await db.query(
      `SELECT o.id::int AS id, a.tx_hash AS "txHash", a.raw_tx AS raw, a.gas_nonce::int AS "gasNonce"
       FROM orders o JOIN LATERAL (
         SELECT tx_hash, raw_tx, gas_nonce FROM transaction_attempts WHERE order_id = o.id ORDER BY id DESC LIMIT 1
       ) a ON true
       WHERE o.status IN ('submitted', 'pending_unknown')`,
    )
  ).rows;
  let changed = 0;
  for (const r of rows) {
    try {
      const receipt = await rpc.getTransactionReceipt(r.txHash);
      if (receipt) {
        const to = receipt.status === "success" ? "confirmed" : "reverted";
        if (await transition(db, r.id, ["submitted", "pending_unknown"], to, to === "reverted" ? "transaction reverted on chain" : undefined)) changed++;
        await db.query("UPDATE transaction_attempts SET status = 'mined' WHERE tx_hash = $1", [r.txHash]);
        if (receipt.amountOut !== undefined) {
          await db.query("UPDATE orders SET amount_out = $2 WHERE id = $1", [r.id, receipt.amountOut.toString()]);
        }
        continue;
      }
      if (await rpc.isKnownTransaction(r.txHash)) continue; // in the mempool: wait
      if ((await rpc.getTransactionCount("latest")) <= r.gasNonce) {
        await rpc.sendRawTransaction(r.raw);
        await db.query("UPDATE transaction_attempts SET status = 'broadcast' WHERE tx_hash = $1", [r.txHash]);
        const after = await rpc.getTransactionReceipt(r.txHash);
        const to = !after ? "submitted" : after.status === "success" ? "confirmed" : "reverted";
        if (await transition(db, r.id, ["submitted", "pending_unknown"], to)) changed++;
        if (after?.amountOut !== undefined) {
          await db.query("UPDATE orders SET amount_out = $2 WHERE id = $1", [r.id, after.amountOut.toString()]);
        }
      }
    } catch {
      // RPC down or flaky: keep the current status and try again on the next pass
    }
  }
  return changed;
}
