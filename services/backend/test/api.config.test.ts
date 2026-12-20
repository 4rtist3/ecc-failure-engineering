import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { checkChain, makeClient } from "../src/chain.js";
import { loadConfig, type AppConfig } from "../src/config.js";
import { poolAbi, quote } from "./helpers/chain.js";

let cfg: AppConfig;
let app: ReturnType<typeof buildApp>;

beforeAll(async () => {
  cfg = loadConfig();
  app = buildApp({ cfg, client: makeClient(cfg) });
  await app.ready();
});
afterAll(async () => {
  await app.close();
});

describe("config, quote, health", () => {
  test("config_matches_manifest", async () => {
    const r = await app.inject({ method: "GET", url: "/config" });
    expect(r.statusCode).toBe(200);
    const body = r.json();
    expect(body).toMatchObject({ chainId: 31337, profile: cfg.profile, router: cfg.router, pool: cfg.pool, schemaVersion: 1 });
    expect(body.tokenA).toMatchObject({ symbol: "LBA", decimals: 18 });
    expect(body.tokenB).toMatchObject({ symbol: "LBB", decimals: 6 });
  });

  test("quote_matches_pool", async () => {
    const client = makeClient(cfg);
    const [r0, r1] = await client.readContract({ address: cfg.pool as `0x${string}`, abi: poolAbi, functionName: "getReserves" });
    const amount = 10n ** 18n;
    const r = await app.inject({ method: "GET", url: `/quote?tokenIn=${cfg.tokenA.address}&amountIn=${amount}` });
    expect(r.statusCode).toBe(200);
    expect(r.json().amountOut).toBe(quote(amount, BigInt(r0), BigInt(r1)).toString());
    // The response carries no hard-coded pool fee (14B-109): only what was read from the pool at this block.
    expect(r.json().fee).toBeUndefined();
    expect(typeof r.json().blockNumber).toBe("string");
  });

  test.each([
    ["bad pair", "0x000000000000000000000000000000000000dEaD", "1000"],
    ["negative", "TOKEN_A", "-1"],
    ["decimal", "TOKEN_A", "1.5"],
    ["overflow", "TOKEN_A", (2n ** 256n).toString()],
    ["zero", "TOKEN_A", "0"],
    ["missing", "TOKEN_A", ""],
  ])("quote_rejects_%s", async (_n, token, amount) => {
    const t = token === "TOKEN_A" ? cfg.tokenA.address : token;
    const r = await app.inject({ method: "GET", url: `/quote?tokenIn=${t}&amountIn=${amount}` });
    expect(r.statusCode).toBe(400);
    expect(r.json().code).toBe("INVALID_REQUEST");
  });

  test("health_ready_ok_on_real_chain", async () => {
    const r = await app.inject({ method: "GET", url: "/health/ready" });
    expect(r.statusCode).toBe(200);
    expect((await app.inject({ method: "GET", url: "/health/live" })).statusCode).toBe(200);
  });

  test("API12_ready_fails_on_wrong_genesis", async () => {
    const bad: AppConfig = { ...cfg, genesisHash: `0x${"00".repeat(32)}` as `0x${string}` };
    const res = await checkChain(bad, makeClient(bad));
    expect(res.ready).toBe(false);
    expect(res.problems.join(" ")).toMatch(/genesis/);
    const badApp = buildApp({ cfg: bad, client: makeClient(bad) });
    const r = await badApp.inject({ method: "GET", url: "/health/ready" });
    expect(r.statusCode).toBe(503);
    await badApp.close();
  });

  test("errors_have_request_id_no_stack", async () => {
    const r = await app.inject({ method: "GET", url: "/quote?tokenIn=zzz&amountIn=1" });
    const body = r.json();
    expect(Object.keys(body).sort()).toEqual(["code", "message", "requestId"]);
    expect(JSON.stringify(body)).not.toMatch(/at .*\.ts:\d+/);
    expect((await app.inject({ method: "GET", url: "/nope" })).json().code).toBe("NOT_FOUND");
  });
});
