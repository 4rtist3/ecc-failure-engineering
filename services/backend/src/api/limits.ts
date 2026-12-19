import type { FastifyInstance } from "fastify";
import { sendError } from "./errors.js";

export interface RateLimit {
  capacity: number;
  windowMs: number;
}

/** Hard cap on the number of tracked client buckets (memory bound, whatever the IP churn). */
export const MAX_TRACKED_IPS = 10_000;

/**
 * Fixed-window per-IP limit on the POST /orders route (API08). Matches the routed path, not the raw URL,
 * so a query string cannot bypass it. In-memory: one API process in the lab.
 *
 * The bucket map is bounded: a new window is only ever inserted after expired windows and then the
 * oldest windows have been evicted, so the map never holds more than `maxTrackedIps` entries.
 *
 * Trade-off of that bound: an evicted IP starts again with a full window, so under heavy IP churn the limit
 * degrades to "per tracked IP". It bounds memory, not the total number of requests — with 10 000 buckets and a
 * lab-sized client population no live client is ever evicted.
 */
export function rateLimitOrders(app: FastifyInstance, limit: RateLimit, maxTrackedIps: number = MAX_TRACKED_IPS) {
  const hits = new Map<string, { start: number; count: number }>();
  app.addHook("onRequest", async (req, reply) => {
    if (req.method !== "POST" || req.routeOptions.url !== "/orders") return;
    const now = Date.now();
    const h = hits.get(req.ip);
    if (!h || now - h.start >= limit.windowMs) {
      if (hits.size >= maxTrackedIps) {
        for (const [ip, w] of hits) if (now - w.start >= limit.windowMs) hits.delete(ip);
        // Still full: evict the oldest windows. The Map iterates in insertion order and a restarted
        // window is re-inserted below, so the first keys are the oldest windows.
        for (const ip of hits.keys()) {
          if (hits.size < maxTrackedIps) break;
          hits.delete(ip);
        }
      }
      hits.delete(req.ip); // re-insert so the iteration order stays "oldest window first"
      hits.set(req.ip, { start: now, count: 1 });
      return;
    }
    h.count++;
    if (h.count > limit.capacity) return sendError(req, reply, 429, "RATE_LIMITED", "too many requests");
  });
}
