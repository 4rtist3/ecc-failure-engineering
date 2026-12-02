import type { PublicClient } from "viem";
import { routerAbi } from "../chain.js";
import type { AppConfig } from "../config.js";
import { enqueue } from "../db/jobs.js";
import { insertOrder, transition, type OrderStatus } from "../db/orders.js";
import type { Db } from "../db/pool.js";
import { decryptEnvelope, type EnvelopeRejectReason } from "../envelope/decrypt.js";
import { resolveDecryptionKey } from "../keys/receiverKeys.js";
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
  | { status: 400 | 422; code: "INVALID_REQUEST" | "ENVELOPE_REJECTED" | "ORDER_REJECTED"; reason: string };

/** decrypt → validate → idempotent insert (received) → early chain checks → validated + job, or rejected. */
export async function submitOrder(deps: SubmitDeps, compactJwe: unknown): Promise<SubmitResult> {
  const now = deps.now ?? (() => new Date());
  if (typeof compactJwe !== "string") return { status: 400, code: "INVALID_REQUEST", reason: "jwe_not_string" };
  const env = await decryptEnvelope(compactJwe, (kid) => resolveDecryptionKey(deps.db, deps.cfg.secretsDir, kid, now()));
  if (!env.ok) return { status: 400, code: "ENVELOPE_REJECTED", reason: (env as { reason: EnvelopeRejectReason }).reason };
  const v = await validatePayload(env.payload, deps.cfg);
  if (!v.ok) return { status: v.code === "INVALID_REQUEST" ? 400 : 422, code: v.code, reason: v.reason };

  const ins = await insertOrder(deps.db, {
    chainId: deps.cfg.chainId,
    router: deps.cfg.router,
    orderHash: v.orderHash,
    owner: v.owner,
    orderNonce: v.order.nonce.toString(),
    payload: env.payload,
  });
  if (!ins.inserted) return { status: 202, orderHash: v.orderHash, orderStatus: ins.status };

  let reason: string | null = null;
  try {
    const [block, onchainNonce] = await Promise.all([
      deps.client.getBlock(),
      deps.client.readContract({ address: deps.cfg.router, abi: routerAbi, functionName: "nonces", args: [v.owner] }),
    ]);
    if (v.order.deadline < block.timestamp) reason = "expired";
    else if (v.order.nonce !== onchainNonce) reason = "nonce_mismatch";
  } catch {
    // RPC trouble is not the user's fault: keep it received; a later pass may validate it.
    return { status: 202, orderHash: v.orderHash, orderStatus: "received" };
  }
  if (reason) {
    await transition(deps.db, ins.id, ["received"], "rejected", reason);
    return { status: 202, orderHash: v.orderHash, orderStatus: "rejected" };
  }
  await transition(deps.db, ins.id, ["received"], "validated");
  await enqueue(deps.db, ins.id);
  return { status: 202, orderHash: v.orderHash, orderStatus: "validated" };
}
