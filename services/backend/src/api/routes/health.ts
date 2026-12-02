import type { FastifyInstance } from "fastify";
import type { PublicClient } from "viem";
import { checkChain } from "../../chain.js";
import type { AppConfig } from "../../config.js";

export function healthRoutes(app: FastifyInstance, cfg: AppConfig, client: PublicClient, extra?: () => Promise<string[]>) {
  app.get("/health/live", async () => ({ live: true }));
  app.get("/health/ready", async (_req, reply) => {
    const { problems } = await checkChain(cfg, client);
    if (extra) problems.push(...(await extra()));
    return reply.status(problems.length ? 503 : 200).send({ ready: problems.length === 0, problems });
  });
}
