import type { FastifyInstance } from "fastify";
import { sendError } from "./errors.js";

export interface RateLimit {
  capacity: number;
  windowMs: number;
}

/** Fixed-window per-IP limit on POST /orders (API08). In-memory: one API process in the lab. */
export function rateLimitOrders(app: FastifyInstance, limit: RateLimit) {
  const hits = new Map<string, { start: number; count: number }>();
  app.addHook("onRequest", async (req, reply) => {
    if (req.method !== "POST" || req.url !== "/orders") return;
    const now = Date.now();
    const h = hits.get(req.ip);
    if (!h || now - h.start >= limit.windowMs) {
      hits.set(req.ip, { start: now, count: 1 });
      return;
    }
    h.count++;
    if (h.count > limit.capacity) return sendError(req, reply, 429, "RATE_LIMITED", "too many requests");
  });
}
