import type { FastifyInstance } from "fastify";
import type { PublicClient } from "viem";
import { checkChain } from "../../chain.js";
import type { AppConfig } from "../../config.js";

/** How long one readiness answer is reused. */
const READY_TTL_MS = 3_000;

export function healthRoutes(app: FastifyInstance, cfg: AppConfig, client: PublicClient) {
  // Readiness costs four RPC round-trips (chainId, genesis block, code at router and pool) and is unauthenticated:
  // the edge allows 20 r/s + burst 40 on it, which would be ~120 RPC/s against anvil for a cheap GET. One answer
  // is therefore reused for a few seconds. The cache is per app — never module-wide — so two apps in one process
  // (tests, tools) can never read each other's chain.
  let cached: { at: number; problems: string[] } | null = null;
  let inflight: Promise<string[]> | null = null;
  const probe = async (): Promise<string[]> => (await checkChain(cfg, client)).problems;

  app.get("/health/live", async () => ({ live: true }));
  app.get("/health/ready", async (_req, reply) => {
    const problems = await (async () => {
      if (cached && Date.now() - cached.at < READY_TTL_MS) return cached.problems;
      // Single-flight: a burst of probes waits for the one already running instead of starting another.
      inflight ??= probe()
        .then((p) => {
          cached = { at: Date.now(), problems: p };
          return p;
        })
        .finally(() => {
          inflight = null;
        });
      return inflight;
    })();
    return reply.status(problems.length ? 503 : 200).send({ ready: problems.length === 0, problems });
  });
}
