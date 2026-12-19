import { BlockNotFoundError, getAbiItem, type PublicClient } from "viem";
import { routerAbi } from "../chain.js";
import type { AppConfig } from "../config.js";
import type pg from "pg";

export interface IndexDeps {
  db: pg.Pool;
  client: PublicClient;
  cfg: AppConfig;
  batchSize: bigint;
  /** test-only: throw after inserting events, before commit */
  failAfterInsert?: boolean;
}

export interface IndexResult {
  fromBlock: bigint;
  toBlock: bigint;
  events: number;
  rolledBack: boolean;
}

const swapExecuted = getAbiItem({ abi: routerAbi, name: "SwapExecuted" });

/**
 * One indexer pass. The checkpoint block hash is re-checked against the chain first; on mismatch
 * (local reset or reorg) the projection is rolled back and scanning restarts at deployBlock.
 * The end block is read before and after the logs: if it moved while the batch was being read
 * (reorg), nothing is written and the next pass redoes the range.
 * Events, order projection and checkpoint are written in one transaction.
 */
export async function indexOnce(deps: IndexDeps): Promise<IndexResult> {
  const { db, client, cfg } = deps;
  const contract = cfg.router.toLowerCase();
  let rolledBack = false;
  const cp = (
    await db.query(
      "SELECT block_number::text AS b, block_hash AS h FROM indexer_checkpoints WHERE chain_id = $1 AND contract = $2",
      [cfg.chainId, contract],
    )
  ).rows[0];
  let from = cfg.deployBlock;
  if (cp) {
    let onchain;
    try {
      onchain = await client.getBlock({ blockNumber: BigInt(cp.b) });
    } catch (err) {
      // A missing checkpoint block (shorter reset chain) is a real reset; any other RPC error is
      // transient — propagate it and keep checkpoints/orders untouched so the next pass retries.
      const missing = err instanceof BlockNotFoundError || (err instanceof Error && err.name === "BlockNotFoundError");
      if (!missing) throw err;
      onchain = null;
    }
    if (!onchain || onchain.hash.toLowerCase() !== cp.h.toLowerCase()) {
      await rollback(db, cfg.chainId, contract);
      rolledBack = true;
    } else {
      from = BigInt(cp.b) + 1n;
    }
  }
  const latest = await client.getBlockNumber();
  if (from > latest) return { fromBlock: from, toBlock: latest, events: 0, rolledBack };
  const to = from + deps.batchSize - 1n < latest ? from + deps.batchSize - 1n : latest;
  const toBlock = await client.getBlock({ blockNumber: to });
  const logs = await client.getLogs({ address: cfg.router, event: swapExecuted, fromBlock: from, toBlock: to });
  // A reorg between the two reads would pair the logs of one branch with the checkpoint hash of another,
  // and the next pass would then accept that checkpoint as canonical. Read the end block again: if its hash
  // changed, write nothing — the next pass re-reads the same range on the chain as it is by then. Block hashes
  // chain, so an unchanged end-block hash means the whole [from, to] range is still the branch that was read:
  // a reorg that replaced a block inside the range would have changed every hash after it, this one included.
  const toBlockAfter = await client.getBlock({ blockNumber: to });
  if (toBlockAfter.hash !== toBlock.hash) return { fromBlock: from, toBlock: to, events: 0, rolledBack };

  const tx = await db.connect();
  try {
    await tx.query("BEGIN");
    for (const log of logs) {
      const a = log.args;
      await tx.query(
        `INSERT INTO chain_events (chain_id, block_number, block_hash, tx_hash, log_index, payload)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (chain_id, block_hash, tx_hash, log_index) DO UPDATE SET orphaned = false`,
        [
          cfg.chainId, log.blockNumber.toString(), log.blockHash, log.transactionHash, log.logIndex,
          JSON.stringify({
            event: "SwapExecuted", orderHash: a.orderHash, owner: a.owner, recipient: a.recipient,
            tokenIn: a.tokenIn, tokenOut: a.tokenOut, amountIn: a.amountIn?.toString(),
            amountOut: a.amountOut?.toString(), orderNonce: a.orderNonce?.toString(),
          }),
        ],
      );
      // The event is the on-chain fact: it settles the order whatever the relayer believed.
      await tx.query(
        `UPDATE orders SET status = 'confirmed', tx_hash = $3, amount_out = $4, reason = NULL, updated_at = now()
         WHERE chain_id = $1 AND order_hash = $2`,
        [cfg.chainId, String(a.orderHash).toLowerCase(), log.transactionHash, a.amountOut?.toString()],
      );
    }
    if (deps.failAfterInsert) throw new Error("injected indexer failure");
    await tx.query(
      `INSERT INTO indexer_checkpoints (chain_id, contract, block_number, block_hash) VALUES ($1, $2, $3, $4)
       ON CONFLICT (chain_id, contract) DO UPDATE SET block_number = EXCLUDED.block_number, block_hash = EXCLUDED.block_hash, updated_at = now()`,
      [cfg.chainId, contract, to.toString(), toBlock.hash],
    );
    await tx.query("COMMIT");
  } catch (err) {
    await tx.query("ROLLBACK");
    throw err;
  } finally {
    tx.release();
  }
  return { fromBlock: from, toBlock: to, events: logs.length, rolledBack };
}

/**
 * Orphan every indexed event of this chain, reject every order of this chain that is not already rejected
 * (old-chain txs must never be replayed; canonical events found again by the rescan re-confirm their orders),
 * and drop the checkpoint.
 */
async function rollback(db: pg.Pool, chainId: number, contract: string) {
  const tx = await db.connect();
  try {
    await tx.query("BEGIN");
    await tx.query(
      `UPDATE orders SET status = 'rejected', reason = 'chain_reset: chain history changed; sign a new order if it did not execute', updated_at = now()
       WHERE chain_id = $1 AND status <> 'rejected'`,
      [chainId],
    );
    await tx.query(
      `UPDATE relay_jobs rj SET state = 'failed', last_error = 'chain_reset', lease_owner = NULL, lease_expires_at = NULL
       FROM orders o
       WHERE rj.order_id = o.id AND o.chain_id = $1 AND rj.state IN ('queued', 'leased')`,
      [chainId],
    );
    await tx.query("UPDATE chain_events SET orphaned = true WHERE chain_id = $1 AND NOT orphaned", [chainId]);
    await tx.query("DELETE FROM indexer_checkpoints WHERE chain_id = $1 AND contract = $2", [chainId, contract]);
    await tx.query("COMMIT");
  } catch (err) {
    await tx.query("ROLLBACK");
    throw err;
  } finally {
    tx.release();
  }
}
