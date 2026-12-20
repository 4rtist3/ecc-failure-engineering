import type { FastifyInstance } from "fastify";
import type { PublicClient } from "viem";
import { poolAbi } from "../../chain.js";
import type { AppConfig } from "../../config.js";
import { isAddress, parseUint256 } from "../../util/uint.js";
import { sendError } from "../errors.js";

export function quoteRoutes(app: FastifyInstance, cfg: AppConfig, client: PublicClient) {
  app.get("/quote", async (req, reply) => {
    const q = req.query as Record<string, unknown>;
    const amountIn = parseUint256(q.amountIn);
    const tokenIn = q.tokenIn;
    const known = [cfg.tokenA.address, cfg.tokenB.address].map((a) => a.toLowerCase());
    if (!isAddress(tokenIn) || !known.includes(tokenIn.toLowerCase()) || amountIn === null || amountIn === 0n) {
      return sendError(req, reply, 400, "INVALID_REQUEST", "tokenIn must be a pool token and amountIn a positive integer string");
    }
    try {
      const blockNumber = await client.getBlockNumber();
      const amountOut = await client.readContract({
        address: cfg.pool,
        abi: poolAbi,
        functionName: "quoteExactInput",
        args: [tokenIn, amountIn],
        blockNumber,
      });
      // No `fee` field: the pool exposes no fee getter, and a copy of PoolMath's 3/1000 in the API could drift from
      // the contract without anything noticing. Clients that need the fee read the pool maths, not this route.
      return { amountOut: amountOut.toString(), blockNumber: blockNumber.toString() };
    } catch {
      return sendError(req, reply, 400, "INVALID_REQUEST", "pool cannot quote this amount");
    }
  });
}
