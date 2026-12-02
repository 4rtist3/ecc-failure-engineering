import { Writable } from "node:stream";
import { afterEach, beforeEach, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { createLogger } from "../src/log.js";
import { backendFixture } from "./helpers/backend.js";
import { makeOrder, seal } from "./helpers/orders.js";

let fx: Awaited<ReturnType<typeof backendFixture>>;
beforeEach(async () => {
  fx = await backendFixture();
});
afterEach(async () => {
  await fx.db.close();
});

describe("limits and logging", () => {
  test("API08_body_too_large_413", async () => {
    const app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool });
    const r = await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a".repeat(20_000) } });
    await app.close();
    expect(r.statusCode).toBe(413);
    expect(r.json().code).toBe("INVALID_REQUEST");
  });

  test("API08_rate_limited_429", async () => {
    const app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool, rateLimit: { capacity: 3, windowMs: 60_000 } });
    const codes = [];
    for (let i = 0; i < 5; i++) codes.push((await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a.b.c.d.e" } })).statusCode);
    const r = await app.inject({ method: "POST", url: "/orders", payload: { jwe: "a.b.c.d.e" } });
    await app.close();
    expect(codes.slice(0, 3).every((c) => c === 400)).toBe(true);
    expect(codes.slice(3)).toEqual([429, 429]);
    expect(r.json().code).toBe("RATE_LIMITED");
  });

  test("API13_logs_have_no_secrets", async () => {
    const lines: string[] = [];
    const sink = new Writable({ write(chunk, _e, cb) { lines.push(chunk.toString()); cb(); } });
    const logger = createLogger(sink);
    const app = buildApp({ cfg: fx.cfg, client: fx.client, db: fx.db.pool, logger });
    const o = await makeOrder(fx.cfg);
    const good = await seal(o.payload, fx.jwk, fx.kid);
    const bad = good.slice(0, -3) + "AAA";
    await app.inject({ method: "POST", url: "/orders", payload: { jwe: good } });
    await app.inject({ method: "POST", url: "/orders", payload: { jwe: bad } });
    await app.close();
    const all = lines.join("\n");
    expect(all.length).toBeGreaterThan(0);
    const privJwk = JSON.parse((await import("node:fs")).readFileSync(`${fx.cfg.secretsDir}/receiver/${fx.kid}.json`, "utf8"));
    for (const secret of [good, good.split(".")[3], o.signature.slice(2, 40), privJwk.d, "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"]) {
      expect(all).not.toContain(secret);
    }
    expect(all).toMatch(/orderHash|reason/);
  });
});
