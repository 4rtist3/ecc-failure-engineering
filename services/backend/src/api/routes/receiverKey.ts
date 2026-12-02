import type { FastifyInstance } from "fastify";
import type { Db } from "../../db/pool.js";
import { activeReceiverKey } from "../../keys/receiverKeys.js";
import { sendError } from "../errors.js";

export function receiverKeyRoutes(app: FastifyInstance, db: Db, now: () => Date) {
  app.get("/receiver-key", async (req, reply) => {
    const k = await activeReceiverKey(db, now());
    if (!k) return sendError(req, reply, 503, "TEMPORARILY_UNAVAILABLE", "no active receiver key");
    const { kty, crv, x, y } = k.jwk;
    return { kid: k.kid, jwk: { kty, crv, x, y }, validUntil: k.validUntil };
  });
}
