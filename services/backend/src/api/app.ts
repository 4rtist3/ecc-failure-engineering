import { randomUUID } from "node:crypto";
import Fastify, { type FastifyInstance } from "fastify";
import type { PublicClient } from "viem";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/pool.js";
import { historyRoutes } from "./routes/history.js";
import { orderRoutes } from "./routes/orders.js";
import { receiverKeyRoutes } from "./routes/receiverKey.js";
import { sendError } from "./errors.js";
import { configRoutes } from "./routes/config.js";
import { healthRoutes } from "./routes/health.js";
import { quoteRoutes } from "./routes/quote.js";

export interface AppDeps {
  cfg: AppConfig;
  client: PublicClient;
  db?: Db;
  now?: () => Date;
}

export function buildApp(deps: AppDeps): FastifyInstance {
  const app = Fastify({ logger: false, genReqId: () => randomUUID() });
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
    orderRoutes(app, deps.cfg, deps.db, deps.client, now);
    historyRoutes(app, deps.cfg, deps.db);
  }
  return app;
}
