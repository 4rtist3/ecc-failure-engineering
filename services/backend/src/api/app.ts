import { randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance } from "fastify";
import type { Logger } from "pino";
import type { PublicClient } from "viem";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/pool.js";
import type { ChallengeStore } from "../auth/challenge.js";
import type { AuthDeps } from "../auth/verify.js";
import { authRoutes } from "./routes/auth.js";
import { historyRoutes } from "./routes/history.js";
import { orderRoutes } from "./routes/orders.js";
import { receiverKeyRoutes } from "./routes/receiverKey.js";
import { sendError } from "./errors.js";
import { rateLimitOrders, type RateLimit } from "./limits.js";
import { corsLocal } from "./cors.js";
import { configRoutes } from "./routes/config.js";
import { healthRoutes } from "./routes/health.js";
import type { Telemetry } from "../telemetry.js";
import { quoteRoutes } from "./routes/quote.js";

export interface AppDeps {
  cfg: AppConfig;
  client: PublicClient;
  db?: Db;
  now?: () => Date;
  logger?: Logger;
  rateLimit?: RateLimit;
  /** Structured, secret-redacting event sink (telemetry.ts). Absent in most tests. */
  telemetry?: Telemetry;
  /** JWT login: keyring + verifier policy + challenge store. Without it /auth is absent and history is closed. */
  auth?: AuthDeps & { store: ChallengeStore };
}

/** Number of proxies in front of the API (the nginx edge). */
export const TRUSTED_PROXY_HOPS = 1;
// Fastify 5 treats a bare numeric `trustProxy` as fail-closed (trusts nobody, so req.ip is always the proxy and
// every client shares one rate-limit bucket); the equivalent bounded form is a hop predicate.
const trustOneHop = (_addr: string, hop: number) => hop < TRUSTED_PROXY_HOPS;

export const BODY_LIMIT_BYTES = 16 * 1024;

export function buildApp(deps: AppDeps): FastifyInstance {
  const app = Fastify({
    ...(deps.logger ? { loggerInstance: deps.logger } : { logger: false }),
    genReqId: () => randomUUID(),
    bodyLimit: BODY_LIMIT_BYTES,
    // Exactly ONE trusted hop (the nginx edge, which sets X-Forwarded-For to the real peer). Never `true`: that trusts
    // a client-forged left-most chain and lets an attacker pick its own rate-limit bucket.
    trustProxy: trustOneHop,
  }) as unknown as FastifyInstance;
  corsLocal(app);
  rateLimitOrders(app, deps.rateLimit ?? { capacity: 30, windowMs: 10_000 });
  if (deps.telemetry) {
    const t = deps.telemetry;
    // One event per response: the routed path (never the raw URL/query), status and request id.
    app.addHook("onResponse", async (req, reply) => {
      t.record({ event: "request", request_id: req.id, method: req.method, route: req.routeOptions?.url ?? "unmatched", status: reply.statusCode });
    });
  }
  app.setNotFoundHandler((req, reply) => sendError(req, reply, 404, "NOT_FOUND", "route not found"));
  app.setErrorHandler((err: any, req, reply) => {
    const status = typeof err.statusCode === "number" && err.statusCode >= 400 && err.statusCode < 500 ? err.statusCode : 500;
    if (status === 500) return sendError(req, reply, 500, "TEMPORARILY_UNAVAILABLE", "internal error");
    return sendError(req, reply, status, "INVALID_REQUEST", "invalid request");
  });
  configRoutes(app, deps.cfg);
  quoteRoutes(app, deps.cfg, deps.client);
  healthRoutes(app, deps.cfg, deps.client);
  const now = deps.now ?? (() => new Date());
  if (deps.db) {
    receiverKeyRoutes(app, deps.db, now);
    orderRoutes(app, deps.cfg, deps.db, deps.client, now, deps.telemetry);
    historyRoutes(app, deps.cfg, deps.db, deps.auth);
  }
  if (deps.auth) {
    authRoutes(app, deps.auth.store, deps.auth);
  }
  return app;
}
