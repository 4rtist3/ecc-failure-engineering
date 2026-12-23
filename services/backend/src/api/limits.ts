import type { FastifyInstance } from "fastify";
import { sendError } from "./errors.js";

export interface RateLimit {
  capacity: number;
  windowMs: number;
}

/** Hard cap on the number of tracked client buckets (memory bound, whatever the IP churn). */
export const MAX_TRACKED_IPS = 10_000;

/**
 * Budget of the two login routes, which cost something without any credential: /auth/challenge writes a row per
 * call and /auth/token runs a secp256k1 recovery per call. Behind the nginx edge they are covered by limit_req;
 * in host mode (API_HOST=127.0.0.1) this is the only ceiling (14B-43).
 */
export const AUTH_RATE_LIMIT: RateLimit = { capacity: 20, windowMs: 10_000 };

/** Budget of the RPC gateway: an open trade page polls several reads every few seconds, so it is far wider. */
export const RPC_RATE_LIMIT: RateLimit = { capacity: 600, windowMs: 10_000 };

/**
 * Fixed-window per-IP limit on every unauthenticated POST that costs work: POST /orders (API08), the two login
 * routes and the RPC gateway. Matches the routed path, not the raw URL, so a query string cannot bypass it; an unmatched path
 * (`routeOptions.url === undefined`) is not limited because no route runs. In-memory: one API process in the lab.
 *
 * Buckets are keyed by route AND client IP, so one caller cannot spend the /orders budget on /auth/token.
 *
 * The bucket map is bounded: a new window is only ever inserted after expired windows and then the
 * oldest windows have been evicted, so the map never holds more than `maxTrackedIps` entries.
 *
 * Trade-off of that bound: an evicted IP starts again with a full window, so under heavy IP churn the limit
 * degrades to "per tracked IP". It bounds memory, not the total number of requests — with 10 000 buckets and a
 * lab-sized client population no live client is ever evicted.
 */
export function rateLimitOrders(app: FastifyInstance, limit: RateLimit, maxTrackedIps: number = MAX_TRACKED_IPS) {
  const budgets = new Map<string, RateLimit>([
    ["/orders", limit],
    ["/auth/challenge", AUTH_RATE_LIMIT],
    ["/auth/token", AUTH_RATE_LIMIT],
    ["/rpc", RPC_RATE_LIMIT],
  ]);
  const hits = new Map<string, { start: number; count: number }>();
  app.addHook("onRequest", async (req, reply) => {
    if (req.method !== "POST") return;
    const route = req.routeOptions?.url;
    const budget = route === undefined ? undefined : budgets.get(route);
    if (!budget) return;
    const key = `${route}|${req.ip}`;
    const now = Date.now();
    const h = hits.get(key);
    if (!h || now - h.start >= budget.windowMs) {
      if (hits.size >= maxTrackedIps) {
        for (const [bucket, w] of hits) if (now - w.start >= budget.windowMs) hits.delete(bucket);
        // Still full: evict the oldest windows. The Map iterates in insertion order and a restarted
        // window is re-inserted below, so the first keys are the oldest windows.
        for (const bucket of hits.keys()) {
          if (hits.size < maxTrackedIps) break;
          hits.delete(bucket);
        }
      }
      hits.delete(key); // re-insert so the iteration order stays "oldest window first"
      hits.set(key, { start: now, count: 1 });
      return;
    }
    h.count++;
    if (h.count > budget.capacity) return sendError(req, reply, 429, "RATE_LIMITED", "too many requests");
  });
}
