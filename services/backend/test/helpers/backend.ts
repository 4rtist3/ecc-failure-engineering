import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JWK } from "jose";
import { privateKeyToAccount } from "viem/accounts";
import { makeClient } from "../../src/chain.js";
import { loadConfig, type AppConfig } from "../../src/config.js";
import { generateReceiverKey } from "../../src/keys/receiverKeys.js";
import { submitOrder } from "../../src/orders/service.js";
import { viemRelayRpc } from "../../src/relayer/rpc.js";
import { freshDb } from "./db.js";
import { makeOrder, RELAYER_PK, seal, type OrderJson } from "./orders.js";
import { publicKeyOf } from "./receiverKeys.js";

/** Fresh DB schema + secrets dir (receiver key, relayer gas key) + helpers to submit orders. */
export async function backendFixture() {
  const db = await freshDb();
  const secretsDir = mkdtempSync(join(tmpdir(), "ecclab-secrets-"));
  mkdirSync(secretsDir, { recursive: true });
  writeFileSync(join(secretsDir, "relayer.key"), RELAYER_PK, { mode: 0o600 });
  const cfg: AppConfig = { ...loadConfig(), secretsDir };
  const { kid } = await generateReceiverKey(db.pool, secretsDir, new Date());
  const jwk = (await publicKeyOf(db.pool, kid)) as JWK;
  const client = makeClient(cfg);
  const rpc = viemRelayRpc(cfg, privateKeyToAccount(RELAYER_PK));
  async function submit(over: Partial<OrderJson> = {}, pk?: `0x${string}`) {
    const o = await makeOrder(cfg, over, pk);
    const res = await submitOrder({ cfg, db: db.pool, client }, await seal(o.payload, jwk, kid));
    if (res.status !== 202) throw new Error(`submit failed: ${JSON.stringify(res)}`);
    return { ...o, orderHash: res.orderHash };
  }
  const order = async (hash: string) =>
    (await db.pool.query("SELECT id::int, status, reason, tx_hash AS \"txHash\", amount_out::text AS \"amountOut\" FROM orders WHERE order_hash = $1", [hash.toLowerCase()])).rows[0];
  return { db, cfg, client, rpc, kid, jwk, submit, order };
}
