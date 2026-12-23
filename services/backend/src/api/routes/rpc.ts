import type { FastifyInstance } from "fastify";
import { parseTransaction, type Hex } from "viem";
import type { AppConfig } from "../../config.js";
import { sendError } from "../errors.js";

/**
 * Browser → chain gateway (POST /rpc, reached as https://<edge>/api/rpc).
 *
 * The chain container is not published, and must not be: anvil answers `anvil_*`, `evm_*` and
 * `eth_sendTransaction` from unlocked accounts to whoever can connect. A browser wallet still has to
 * read state and broadcast its approve, so the API forwards exactly the methods below and nothing else.
 *
 * - No method that makes the node sign: the wallet signs, the gateway only carries `eth_sendRawTransaction`.
 * - A raw transaction must call one of this exchange's own contracts and carry no ETH.
 */
export const RPC_METHODS: ReadonlySet<string> = new Set([
  "eth_blockNumber",
  "eth_call",
  "eth_chainId",
  "eth_estimateGas",
  "eth_feeHistory",
  "eth_gasPrice",
  "eth_getBalance",
  "eth_getBlockByHash",
  "eth_getBlockByNumber",
  "eth_getCode",
  "eth_getLogs",
  "eth_getTransactionByHash",
  "eth_getTransactionCount",
  "eth_getTransactionReceipt",
  "eth_maxPriorityFeePerGas",
  "eth_sendRawTransaction",
  "net_version",
]);

const UPSTREAM_TIMEOUT_MS = 5_000;

type RpcId = string | number | null;

/** Why this raw transaction may not go through the gateway, or null when it may. */
export function refuseRawTransaction(raw: unknown, allowedTo: ReadonlySet<string>): string | null {
  if (typeof raw !== "string" || !/^0x[0-9a-fA-F]+$/.test(raw)) return "malformed transaction";
  let tx: { to?: Hex | null; value?: bigint };
  try {
    tx = parseTransaction(raw as Hex);
  } catch {
    return "malformed transaction";
  }
  if (!tx.to || !allowedTo.has(tx.to.toLowerCase())) return "transaction must call a contract of this exchange";
  if (tx.value) return "transaction must not carry ETH";
  return null;
}

export function rpcRoutes(app: FastifyInstance, cfg: AppConfig) {
  app.post("/rpc", async (req, reply) => {
    const b = req.body as { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown } | null;
    // One call per request: a batch would let a single request spend many units of the rate limit.
    if (typeof b !== "object" || b === null || Array.isArray(b) || b.jsonrpc !== "2.0" || typeof b.method !== "string" || (b.params !== undefined && !Array.isArray(b.params))) {
      return sendError(req, reply, 400, "INVALID_REQUEST", "expected one JSON-RPC 2.0 request object");
    }
    const id: RpcId = typeof b.id === "string" || typeof b.id === "number" ? b.id : null;
    const params = (b.params ?? []) as unknown[];
    // JSON-RPC errors travel with HTTP 200, as from any node: wallets read `error.code`, not the status.
    const refuse = (code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });
    if (!RPC_METHODS.has(b.method)) return refuse(-32601, "the method is not available through this gateway");
    // A third parameter of eth_call / eth_estimateGas is a state override; no wallet flow here needs one.
    if ((b.method === "eth_call" || b.method === "eth_estimateGas") && params.length > 2) return refuse(-32602, "state overrides are not accepted");
    if (b.method === "eth_sendRawTransaction") {
      const allowedTo = new Set([cfg.router, cfg.pool, cfg.faucet, cfg.tokenA.address, cfg.tokenB.address].map((a) => a.toLowerCase()));
      const why = refuseRawTransaction(params[0], allowedTo);
      if (why) return refuse(-32602, why);
    }
    try {
      const r = await fetch(cfg.rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method: b.method, params }),
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
      return await r.json();
    } catch {
      return sendError(req, reply, 503, "TEMPORARILY_UNAVAILABLE", "chain unreachable");
    }
  });
}
