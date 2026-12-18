import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { issueToken } from "../src/auth/token.js";
import { STRICT } from "../src/auth/verify.js";
import { newJwtKeyring } from "../src/keys/jwtKeys.js";
import { backendFixture } from "./helpers/backend.js";
import { MemoryChallengeStore } from "./helpers/memoryChallengeStore.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
let app: ReturnType<typeof buildApp>;
let token: string;
const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

beforeEach(async () => {
  fx = await backendFixture();
  const ring = newJwtKeyring();
  app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool, auth: { ring, policy: STRICT, now: () => new Date(), store: new MemoryChallengeStore() } });
  token = await issueToken(ring, OWNER, new Date());
  await app.ready();
});
afterEach(async () => {
  await app.close();
  await fx.db.close();
});

async function seedOrders(k: number, start = 0) {
  for (let i = start; i < start + k; i++) {
    const hash = `0x${i.toString(16).padStart(64, "0")}`;
    await fx.db.pool.query(
      `INSERT INTO orders (chain_id, router, order_hash, owner, order_nonce, payload, status, created_at)
       VALUES (31337, $1, $2, $3, $4, $5, 'validated', now() - ($6::int * interval '1 second'))`,
      [fx.cfg.router.toLowerCase(), hash, OWNER.toLowerCase(), i, JSON.stringify({ order: { amountIn: "5" } }), 1000 - i],
    );
  }
}
// /wallets/:address/orders needs a JWT whose sub is the address (covered in test/unit/auth.test.ts); /orders/:hash does not.
const get = (url: string) => app.inject({ method: "GET", url, headers: { authorization: `Bearer ${token}` } });

describe("history API", () => {
  test("get_order_by_hash", async () => {
    const o = await fx.submit();
    const r = await get(`/orders/${o.orderHash}`);
    expect(r.statusCode).toBe(200);
    expect(r.json()).toMatchObject({ orderHash: o.orderHash, status: "validated", owner: OWNER.toLowerCase(), amountIn: o.order.amountIn });
  });

  test("hash_malformed_400_and_not_found_404", async () => {
    expect((await get("/orders/0x1234")).json().code).toBe("INVALID_REQUEST");
    const r = await get(`/orders/0x${"ab".repeat(32)}`);
    expect(r.statusCode).toBe(404);
    expect(r.json().code).toBe("NOT_FOUND");
  });

  test("API11_pagination_stable_under_inserts", async () => {
    await seedOrders(25);
    const seen: string[] = [];
    let cursor: string | null = null;
    let first = true;
    do {
      const r = await get(`/wallets/${OWNER}/orders?limit=10${cursor ? `&cursor=${cursor}` : ""}`);
      expect(r.statusCode).toBe(200);
      seen.push(...r.json().items.map((x: any) => x.orderHash));
      cursor = r.json().nextCursor;
      if (first) {
        await seedOrders(5, 100); // newer rows arrive after page 1 (created_at older offsets are smaller)
        first = false;
      }
    } while (cursor);
    const original = seen.filter((h) => parseInt(h, 16) < 100);
    expect(new Set(original).size).toBe(25);
    expect(original.length).toBe(25);
  });

  test("pagination_keeps_rows_within_same_millisecond", async () => {
    for (let i = 0; i < 4; i++) {
      await fx.db.pool.query(
        `INSERT INTO orders (chain_id, router, order_hash, owner, order_nonce, payload, created_at)
         VALUES (31337, $1, $2, $3, $4, '{}', $5::timestamptz)`,
        [fx.cfg.router.toLowerCase(), `0x${(500 + i).toString(16).padStart(64, "0")}`, OWNER.toLowerCase(), i, `2026-01-01T00:00:00.1234${i}1Z`],
      );
    }
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const r = await get(`/wallets/${OWNER}/orders?limit=1${cursor ? `&cursor=${cursor}` : ""}`);
      seen.push(...r.json().items.map((x: any) => x.orderHash));
      cursor = r.json().nextCursor;
    } while (cursor);
    expect(new Set(seen).size).toBe(4);
  });

  test.each(["!!!", "eyJub3QiOiJ2YWxpZCJ9", Buffer.from("2026-01-01T00:00:00Z|abc").toString("base64url")])(
    "bad_cursor_400 %s",
    async (c) => {
      const r = await get(`/wallets/${OWNER}/orders?cursor=${c}`);
      expect(r.statusCode).toBe(400);
      expect(r.json().code).toBe("INVALID_REQUEST");
    },
  );

  test.each(["0", "101", "-1", "abc"])("limit_out_of_range_400 %s", async (l) => {
    expect((await get(`/wallets/${OWNER}/orders?limit=${l}`)).statusCode).toBe(400);
  });

  test("address_bad_400", async () => {
    expect((await get(`/wallets/0x12/orders`)).statusCode).toBe(400);
  });
});
