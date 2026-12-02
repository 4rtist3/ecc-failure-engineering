import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../../config.js";

export function configRoutes(app: FastifyInstance, cfg: AppConfig) {
  app.get("/config", async () => ({
    chainId: cfg.chainId,
    router: cfg.router,
    pool: cfg.pool,
    faucet: cfg.faucet,
    tokenA: cfg.tokenA,
    tokenB: cfg.tokenB,
    schemaVersion: 1,
  }));
}
