import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../../config.js";

/** Public deployment facts. `faults` is the profile file verbatim (no secrets in it): the lab
 * wallet reads `faults.signer` to know which nonce build it ships with, and the evidence views
 * show `disabled_controls`. Nothing here can change the profile — it is read-only. */
export function configRoutes(app: FastifyInstance, cfg: AppConfig) {
  app.get("/config", async () => ({
    chainId: cfg.chainId,
    profile: cfg.profile,
    router: cfg.router,
    pool: cfg.pool,
    faucet: cfg.faucet,
    tokenA: cfg.tokenA,
    tokenB: cfg.tokenB,
    schemaVersion: 1,
    faults: cfg.faults,
  }));
}
