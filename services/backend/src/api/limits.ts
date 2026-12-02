import type { FastifyInstance } from "fastify";
import { sendError } from "./errors.js";

export interface RateLimit {
  capacity: number;
  windowMs: number;
}

const MAX_TRACKED_IPS = 10_000;

/**
 * Fixed-window per-IP limit on the POST /orders route (API08). Matches the routed path, not the raw URL,
 * so a query string cannot bypass it. In-memory: one API process in the lab.
 */
export function rateLimitOrders(app: FastifyInstance, limit: RateLimit) {
  const hits = new Map<string, { start: number; count: number }>();
  app.addHook("onRequest", async (req, reply) => {
    if (req.method !== "POST" || req.routeOptions.url !== "/orders") return;
    const now = Date.now();
    if (hits.size > MAX_TRACKED_IPS) {
      for (const [ip, h] of hits) if (now - h.start >= limit.windowMs) hits.delete(ip);
    }
    const h = hits.get(req.ip);
    if (!h || now - h.start >= limit.windowMs) {
      hits.set(req.ip, { start: now, count: 1 });
      return;
    }
    h.count++;
    if (h.count > limit.capacity) return sendError(req, reply, 429, "RATE_LIMITED", "too many requests");
  });
}
