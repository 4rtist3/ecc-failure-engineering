import type { PublicClient } from "viem";
import { routerAbi } from "../chain.js";
import type { AppConfig } from "../config.js";
import { enqueue } from "../db/jobs.js";
import { getOrderById, insertOrder, transition, type OrderStatus } from "../db/orders.js";
import { withTransaction, type Db } from "../db/pool.js";
import { decryptEnvelope, decryptEnvelopeLegacy, type EnvelopeRejectReason } from "../envelope/decrypt.js";
import { resolveDecryptionKey, resolveReceiverPrivateJwk } from "../keys/receiverKeys.js";
import { validatePayload } from "./validate.js";

export interface SubmitDeps {
  cfg: AppConfig;
  db: Db;
  client: PublicClient;
  now?: () => Date;
  log?: (obj: Record<string, unknown>) => void;
}

export type SubmitResult =
  | { status: 202; orderHash: string; orderStatus: OrderStatus }
  | { status: 400 | 409 | 422; code: "INVALID_REQUEST" | "ENVELOPE_REJECTED" | "ORDER_REJECTED" | "ORDER_ALREADY_REJECTED"; reason: string };

/** The single public outcome of any post-parse failure. `reason` is for server logs only. */
const POST_PARSE_REFUSAL = (reason: string): SubmitResult => ({ status: 422, code: "ORDER_REJECTED", reason });

export type AdvanceOutcome = { orderStatus: OrderStatus };

/** Advisory-lock namespace for "one live order per (chain, router, owner, order nonce)". 42001 is the relayer singleton. */
const NONCE_LOCK_ID = 42002;
/** An order in one of these states holds its order nonce: queued for relay, in flight, or already mined. */
const NONCE_HOLDING: OrderStatus[] = ["validated", "submitted", "pending_unknown", "confirmed"];
const NONCE_IN_USE = "nonce_in_use: another live order already carries this order nonce; sign a new order";

/**
 * Early chain checks for a `received` order (deadline, on-chain nonce), then validated + job in one transaction
 * (a crash cannot leave a validated order with no job) or rejected. RPC trouble keeps it `received`.
 * Shared by the POST path and by reconcile's re-visit of stuck `received` orders.
 *
 * The Router's nonce only moves when a swap is mined, so two different orders signed at the same nonce both pass
 * the on-chain check above and would both be queued — the second can only revert on chain (burning the relayer's
 * gas) or fail simulation, and its client holds a 202 that can never settle. Inside the transaction a per-owner
 * advisory lock therefore serialises "check, then mark validated", and a second order at a nonce another live
 * order already holds is rejected on the spot. A `rejected`/`reverted` order does not hold its nonce, so the
 * owner may sign at that nonce again.
 */
export async function advanceReceived(
  deps: { db: Db; cfg: AppConfig; client: PublicClient },
  id: number | string,
  o: { owner: `0x${string}`; nonce: bigint; deadline: bigint },
): Promise<AdvanceOutcome> {
  let reason: string | null = null;
  try {
    const [block, onchainNonce] = await Promise.all([
      deps.client.getBlock(),
      deps.client.readContract({ address: deps.cfg.router, abi: routerAbi, functionName: "nonces", args: [o.owner] }),
    ]);
    if (o.deadline < block.timestamp) reason = "expired";
    else if (o.nonce !== onchainNonce) reason = "nonce_mismatch";
  } catch {
    // RPC trouble is not the user's fault: keep it received; a later pass may validate it.
    return { orderStatus: "received" };
  }
  const current = async (): Promise<AdvanceOutcome> => ({ orderStatus: (await getOrderById(deps.db, id))?.status ?? "received" });
  if (reason) {
    if (await transition(deps.db, id, ["received"], "rejected", reason)) return { orderStatus: "rejected" };
    return current();
  }
  const outcome = await withTransaction(deps.db, async (tx) => {
    await tx.query("SELECT pg_advisory_xact_lock($1, hashtext($2))", [NONCE_LOCK_ID, o.owner.toLowerCase()]);
    // The order itself is excluded: a concurrent resubmission of the SAME hash must still see the row it is
    // advancing, not mistake it for a rival.
    const held = await tx.query(
      `SELECT 1 FROM orders
        WHERE chain_id = $1 AND router = $2 AND lower(owner) = $3 AND order_nonce = $4::numeric
          AND status = ANY($5::text[]) AND id <> $6
        LIMIT 1`,
      [deps.cfg.chainId, deps.cfg.router.toLowerCase(), o.owner.toLowerCase(), o.nonce.toString(), NONCE_HOLDING, id],
    );
    if (held.rows.length) return (await transition(tx, id, ["received"], "rejected", NONCE_IN_USE)) ? "rejected" : null;
    if (!(await transition(tx, id, ["received"], "validated"))) return null;
    await enqueue(tx, id);
    return "validated";
  });
  return outcome ? { orderStatus: outcome } : current();
}

/**
 * decrypt → validate → idempotent insert (received) → early chain checks → validated + job, or rejected.
 * The envelope/body failures stay distinct (a caller must learn the envelope was malformed); once the envelope
 * parsed, every PAYLOAD refusal (schema, pair, policy, signature) collapses to one code/status so the response does
 * not reveal which internal step refused. The precise reason goes to the server log only.
 */
export async function submitOrder(deps: SubmitDeps, compactJwe: unknown): Promise<SubmitResult> {
  const now = deps.now ?? (() => new Date());
  if (typeof compactJwe !== "string") return { status: 400, code: "INVALID_REQUEST", reason: "jwe_not_string" };
  // SEC-C01 follows the deployed profile: validate_point=true → strict receiver (on-curve check);
  // false → the legacy receiver, which multiplies the ephemeral point as supplied.
  const env = deps.cfg.faults.receiver.validate_point
    ? await decryptEnvelope(compactJwe, (kid) => resolveDecryptionKey(deps.db, deps.cfg.secretsDir, kid, now()))
    : await decryptEnvelopeLegacy(compactJwe, (kid) => resolveReceiverPrivateJwk(deps.db, deps.cfg.secretsDir, kid, now()));
  if (!env.ok) return { status: 400, code: "ENVELOPE_REJECTED", reason: (env as { reason: EnvelopeRejectReason }).reason };
  // Only PAYLOAD refusals map to the uniform 422. Anything thrown by storage/RPC after this point is a server fault:
  // it propagates to the error handler (500 TEMPORARILY_UNAVAILABLE, opaque), and once the order is stored a later
  // failure must never tell the client "rejected" (reconcile will still relay the stored `received` order).
  let v;
  try {
    v = await validatePayload(env.payload, deps.cfg);
  } catch {
    return POST_PARSE_REFUSAL("validate_error"); // fixed token: raw error text never reaches logs
  }
  if (!v.ok) return POST_PARSE_REFUSAL(v.reason);

  const ins = await insertOrder(deps.db, {
    chainId: deps.cfg.chainId,
    router: deps.cfg.router,
    orderHash: v.orderHash,
    owner: v.owner,
    orderNonce: v.order.nonce.toString(),
    payload: env.payload,
  });
  // A duplicate still in `received` (earlier chain check hit an RPC error) gets re-checked: resubmitting is the user's retry.
  // A duplicate that already ended `rejected` can never run again — the insert is keyed by (chain, router, orderHash)
  // and only a `validated` order gets a relay job — so a 202 here would promise work that will not happen (L5).
  if (!ins.inserted && ins.status !== "received") {
    if (ins.status === "rejected") return { status: 409, code: "ORDER_ALREADY_REJECTED", reason: "duplicate_of_rejected_order" };
    return { status: 202, orderHash: v.orderHash, orderStatus: ins.status };
  }
  const out = await advanceReceived(deps, ins.id, { owner: v.owner as `0x${string}`, nonce: v.order.nonce, deadline: v.order.deadline });
  return { status: 202, orderHash: v.orderHash, orderStatus: out.orderStatus };
}
