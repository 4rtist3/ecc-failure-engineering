import type { FastifyInstance } from "fastify";
import type { PublicClient } from "viem";
import type { AppConfig } from "../../config.js";
import type { Db } from "../../db/pool.js";
import { submitOrder } from "../../orders/service.js";
import type { Telemetry } from "../../telemetry.js";
import { sendError } from "../errors.js";

const PUBLIC_MESSAGE = {
  INVALID_REQUEST: "request body must be {\"jwe\": \"<compact JWE>\"} with a valid order payload",
  ENVELOPE_REJECTED: "envelope rejected",
  ORDER_REJECTED: "order rejected",
  // A rejected order is terminal and idempotent by orderHash: re-sending the same signed order is a no-op.
  ORDER_ALREADY_REJECTED: "order already rejected; sign a new order",
} as const;

export function orderRoutes(app: FastifyInstance, cfg: AppConfig, db: Db, client: PublicClient, now: () => Date, telemetry?: Telemetry) {
  app.post("/orders", async (req, reply) => {
    const body = req.body as { jwe?: unknown } | undefined;
    const jwe = body && typeof body === "object" && !Array.isArray(body) ? body.jwe : undefined;
    const res = await submitOrder({ cfg, db, client, now }, jwe);
    if (res.status === 202) {
      req.log.info({ orderHash: res.orderHash, status: res.orderStatus }, "order accepted");
      telemetry?.record({ event: "order_accepted", request_id: req.id, order_hash: res.orderHash, status: res.orderStatus });
      return reply.status(202).send({ orderHash: res.orderHash, status: res.orderStatus });
    }
    req.log.info({ code: res.code, reason: res.reason }, "order refused");
    telemetry?.record({ event: "order_refused", request_id: req.id, code: res.code, reason: res.reason });
    return sendError(req, reply, res.status, res.code, PUBLIC_MESSAGE[res.code]);
  });
}
