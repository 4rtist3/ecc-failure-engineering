import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../../config.js";
import { getOrderByHash, listByOwner, type OrderRow } from "../../db/orders.js";
import type { Db } from "../../db/pool.js";
import { isAddress, isHash } from "../../util/uint.js";
import { requireJwt, type AuthDeps } from "../../auth/verify.js";
import { sendError } from "../errors.js";

const view = (o: OrderRow) => ({
  orderHash: o.orderHash,
  status: o.status,
  owner: o.owner,
  amountIn: o.payload?.order?.amountIn ?? null,
  amountOut: o.amountOut,
  txHash: o.txHash,
  reason: o.status === "rejected" || o.status === "reverted" || o.status === "pending_unknown" ? o.reason : null,
  createdAt: o.createdAt.toISOString(),
  updatedAt: o.updatedAt.toISOString(),
});

const encodeCursor = (o: OrderRow) => Buffer.from(`${o.createdAtUs}|${o.id}`).toString("base64url");

/** Cursor = base64url("<created_at microseconds>|<id>"). The id stays the validated text: Number() would round an
 * id above 2^53 and move the keyset boundary (14B-112). */
function decodeCursor(c: unknown): { createdAtUs: string; id: string } | null | "bad" {
  if (c === undefined || c === "") return null;
  if (typeof c !== "string" || !/^[A-Za-z0-9_-]{1,200}$/.test(c)) return "bad";
  const [us, id, ...rest] = Buffer.from(c, "base64url").toString("utf8").split("|");
  if (rest.length || !us || !id || !/^\d{1,18}$/.test(us) || !/^\d{1,18}$/.test(id)) return "bad";
  return { createdAtUs: us, id };
}

export function historyRoutes(app: FastifyInstance, cfg: AppConfig, db: Db, auth?: AuthDeps) {
  app.get("/orders/:hash", async (req, reply) => {
    const { hash } = req.params as { hash: string };
    if (!isHash(hash)) return sendError(req, reply, 400, "INVALID_REQUEST", "order hash must be 0x + 64 hex");
    const o = await getOrderByHash(db, cfg.chainId, cfg.router, hash);
    if (!o) return sendError(req, reply, 404, "NOT_FOUND", "order not found");
    return view(o);
  });

  // Order history is private to its owner: valid JWT whose sub === :address (no auth wired = closed).
  app.get("/wallets/:address/orders", { preHandler: requireJwt(auth) }, async (req, reply) => {
    const { address } = req.params as { address: string };
    const q = req.query as Record<string, unknown>;
    if (!isAddress(address)) return sendError(req, reply, 400, "INVALID_REQUEST", "address must be 0x + 40 hex");
    if ((req as any).jwtSub !== address.toLowerCase()) return sendError(req, reply, 403, "FORBIDDEN", "token subject does not match address");
    const limitRaw = q.limit ?? "20";
    const limit = typeof limitRaw === "string" && /^\d{1,3}$/.test(limitRaw) ? Number(limitRaw) : NaN;
    if (!(limit >= 1 && limit <= 100)) return sendError(req, reply, 400, "INVALID_REQUEST", "limit must be 1..100");
    const cursor = decodeCursor(q.cursor);
    if (cursor === "bad") return sendError(req, reply, 400, "INVALID_REQUEST", "malformed cursor");
    const { rows, hasMore } = await listByOwner(db, address, cursor, limit);
    // A cursor is only handed out when a next page really exists: otherwise every client would fetch one empty
    // page after the last one (14B-46).
    return { items: rows.map(view), nextCursor: hasMore ? encodeCursor(rows[rows.length - 1]) : null };
  });
}
