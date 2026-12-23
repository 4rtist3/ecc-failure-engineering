import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import type { Hex } from "viem";
import { buildApp } from "../../src/api/app.js";
import { RPC_RATE_LIMIT } from "../../src/api/limits.js";
import { RPC_METHODS } from "../../src/api/routes/rpc.js";

const addr = (n: number) => `0x${n.toString(16).padStart(40, "0")}` as Hex;
const ROUTER = addr(1), POOL = addr(2), FAUCET = addr(3), TOKEN_A = "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512" as Hex, TOKEN_B = addr(5);
const acct = privateKeyToAccount(`0x${"11".repeat(32)}`);

let node: Server;
let seen: any[] = [];
let app: ReturnType<typeof buildApp>;
const cfg = (rpcUrl: string) => ({ rpcUrl, router: ROUTER, pool: POOL, faucet: FAUCET, tokenA: { address: TOKEN_A }, tokenB: { address: TOKEN_B } }) as any;

beforeAll(async () => {
  node = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const b = JSON.parse(body);
      seen.push(b);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(b.method === "eth_estimateGas" ? { jsonrpc: "2.0", id: b.id, error: { code: 3, message: "execution reverted", data: "0x1234" } } : { jsonrpc: "2.0", id: b.id, result: "0x1" }));
    });
  });
  await new Promise<void>((r) => node.listen(0, "127.0.0.1", r));
  app = buildApp({ cfg: cfg(`http://127.0.0.1:${(node.address() as AddressInfo).port}`), client: {} as any });
});
afterAll(async () => {
  await app.close();
  node.close();
});
beforeEach(() => {
  seen = [];
});

const call = (payload: unknown, a = app, ip = "203.0.113.1") => a.inject({ method: "POST", url: "/rpc", payload: payload as any, headers: { "x-forwarded-for": ip } });
const rpc = (method: string, params: unknown[] = []) => call({ jsonrpc: "2.0", id: 7, method, params });
const signed = (tx: { to?: Hex; value?: bigint; data?: Hex }) => acct.signTransaction({ chainId: 31337, type: "eip1559", nonce: 0, gas: 100_000n, maxFeePerGas: 1n, maxPriorityFeePerGas: 1n, ...tx });

describe("RPC gateway: what a browser wallet may ask the chain", () => {
  test("forwards an allowed read and returns the node's answer, errors included", async () => {
    const r = await rpc("eth_call", [{ to: POOL, data: "0x" }, "latest"]);
    expect(r.statusCode).toBe(200);
    expect(r.json()).toEqual({ jsonrpc: "2.0", id: 7, result: "0x1" });
    expect(seen).toEqual([{ jsonrpc: "2.0", id: 7, method: "eth_call", params: [{ to: POOL, data: "0x" }, "latest"] }]);
    expect((await rpc("eth_estimateGas", [{ to: POOL }])).json().error).toMatchObject({ code: 3, data: "0x1234" }); // the DApp decodes reverts
  });

  test("never reaches the node with a method that signs, cheats or administers", async () => {
    for (const m of ["eth_sendTransaction", "eth_sign", "eth_signTypedData_v4", "personal_sign", "eth_accounts", "anvil_setBalance", "anvil_impersonateAccount", "evm_mine", "evm_revert", "hardhat_reset", "debug_traceCall", "txpool_content", "constructor", "ETH_CALL"]) {
      const r = await rpc(m, []);
      expect(r.json(), m).toMatchObject({ id: 7, error: { code: -32601 } });
      expect(RPC_METHODS.has(m)).toBe(false);
    }
    expect(seen).toEqual([]);
  });

  test("carries a signed transaction only to this exchange's contracts, without ETH", async () => {
    for (const to of [ROUTER, POOL, FAUCET, TOKEN_A, TOKEN_B]) expect((await rpc("eth_sendRawTransaction", [await signed({ to, data: "0x1234" })])).json().result).toBe("0x1");
    expect(seen).toHaveLength(5);
    seen = [];
    const refused = [await signed({ to: addr(99) }), await signed({ to: ROUTER, value: 1n }), await signed({ data: "0x6000" }), "0xdeadbeef", "nope", 5, undefined];
    for (const raw of refused) expect((await rpc("eth_sendRawTransaction", [raw])).json().error?.code).toBe(-32602);
    expect(seen).toEqual([]);
  });

  test("refuses state overrides, batches and malformed bodies", async () => {
    expect((await rpc("eth_call", [{ to: POOL }, "latest", { [POOL]: { balance: "0x1" } }])).json().error.code).toBe(-32602);
    const one = { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] };
    for (const body of [[one, one], { ...one, jsonrpc: "1.0" }, { ...one, method: 5 }, { ...one, params: {} }]) expect((await call(body)).statusCode).toBe(400);
    expect(seen).toEqual([]);
  });

  test("has its own per-client budget", async () => {
    const a = buildApp({ cfg: cfg("http://127.0.0.1:1"), client: {} as any });
    const codes = new Set<number>();
    for (let i = 0; i < RPC_RATE_LIMIT.capacity; i++) codes.add((await call({ jsonrpc: "2.0", id: 1, method: "evm_mine" }, a)).statusCode);
    expect([...codes]).toEqual([200]);
    expect((await call({ jsonrpc: "2.0", id: 1, method: "evm_mine" }, a)).statusCode).toBe(429);
    expect((await call({ jsonrpc: "2.0", id: 1, method: "evm_mine" }, a, "203.0.113.2")).statusCode).toBe(200);
    await a.close();
  });

  test("an unreachable chain is a 503, without the internal address", async () => {
    const a = buildApp({ cfg: cfg("http://127.0.0.1:1"), client: {} as any });
    const r = await call({ jsonrpc: "2.0", id: 1, method: "eth_chainId" }, a);
    expect(r.statusCode).toBe(503);
    expect(r.body).not.toContain("127.0.0.1");
    await a.close();
  });
});

test("the edge sends the browser nowhere but its own origin, and proxies the gateway", () => {
  const conf = readFileSync(new URL("../../../../deploy/nginx/edge.conf", import.meta.url), "utf8");
  expect(conf).toMatch(/connect-src 'self';/);
  expect(conf).toMatch(/location = \/api\/rpc \{[^}]*limit_req zone=rpc_rl[^}]*proxy_pass http:\/\/api:8080\/rpc;/);
});
