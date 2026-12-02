import { privateKeyToAccount } from "viem/accounts";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { erc20Abi } from "../src/chain.js";
import { cliSubmit } from "../src/cli/submit.js";
import { indexOnce } from "../src/indexer/scan.js";
import { reconcile } from "../src/relayer/reconcile.js";
import { runOnce } from "../src/relayer/worker.js";
import { backendFixture } from "./helpers/backend.js";
import { OWNER_PK } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
let app: ReturnType<typeof buildApp>;
let baseUrl: string;
beforeEach(async () => {
  fx = await backendFixture();
  app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool });
  baseUrl = await app.listen({ host: "127.0.0.1", port: 0 });
});
afterEach(async () => {
  await app.close();
  await fx.db.close();
});

describe("end to end", () => {
  test("e2e_cli_to_history", async () => {
    const owner = privateKeyToAccount(OWNER_PK).address;
    const before = await fx.client.readContract({ address: fx.cfg.tokenB.address, abi: erc20Abi, functionName: "balanceOf", args: [owner] });
    const { orderHash } = await cliSubmit({ apiUrl: baseUrl, rpcUrl: fx.cfg.rpcUrl, privateKey: OWNER_PK, from: "LBA", amount: "1" });
    const deadline = Date.now() + 15_000;
    let status = "";
    let body: any;
    while (Date.now() < deadline) {
      await runOnce({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, workerId: "e2e", leaseMs: 60_000 });
      await reconcile({ db: fx.db.pool, rpc: fx.rpc, cfg: fx.cfg, workerId: "e2e", leaseMs: 60_000 });
      await indexOnce({ db: fx.db.pool, client: fx.client, cfg: fx.cfg, batchSize: 1000n });
      body = (await fetch(`${baseUrl}/orders/${orderHash}`).then((r) => r.json())) as any;
      status = body.status;
      if (status === "confirmed") break;
      await new Promise((r) => setTimeout(r, 200));
    }
    expect(status).toBe("confirmed");
    expect(body.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    const after = await fx.client.readContract({ address: fx.cfg.tokenB.address, abi: erc20Abi, functionName: "balanceOf", args: [owner] });
    expect(after - before).toBe(BigInt(body.amountOut));
  });
});
