import { describe, expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import Fastify from "fastify";
import { buildApp } from "../../src/api/app.js";
import { rateLimitOrders } from "../../src/api/limits.js";
import { createLogger } from "../../src/log.js";

const app = (capacity: number) => buildApp({ cfg: {} as any, client: {} as any, db: {} as any, rateLimit: { capacity, windowMs: 60_000 } });
const post = (a: ReturnType<typeof app>, xff: string) =>
  a.inject({ method: "POST", url: "/orders", payload: { jwe: 5 }, remoteAddress: "172.20.0.2", headers: { "x-forwarded-for": xff } });

describe("rate limit keys on the real client IP", () => {
  test("rate_limit_uses_client_ip_not_proxy", async () => {
    const a = app(2);
    // The edge sets X-Forwarded-For to $remote_addr (see the nginx assertion below), so one trusted hop is the real
    // peer; if the header ever arrives with extra hops, the RIGHT-most entry is still the trusted one.
    // An attacker prepending fresh fake hops must stay in the same bucket.
    const codes = [];
    for (let i = 0; i < 4; i++) codes.push((await post(a, `9.9.9.${i}, 203.0.113.7`)).statusCode);
    expect(codes).toEqual([400, 400, 429, 429]);
    // A different real client (different appended hop) has its own bucket, so the proxy hop is not the key.
    expect((await post(a, "203.0.113.8")).statusCode).toBe(400);
    await a.close();
  });

  test("trust_proxy_is_one_bounded_hop", async () => {
    const a = app(10);
    a.get("/ip", async (req) => ({ ip: req.ip }));
    const r = await a.inject({ method: "GET", url: "/ip", remoteAddress: "172.20.0.2", headers: { "x-forwarded-for": "6.6.6.6, 7.7.7.7, 203.0.113.7" } });
    expect(r.json().ip).toBe("203.0.113.7");
    await a.close();
  });
});

describe("rate limit map is bounded", () => {
  test("oldest_windows_are_evicted_once_the_cap_is_reached", async () => {
    const a = Fastify();
    a.post("/orders", async () => ({ ok: true }));
    rateLimitOrders(a, { capacity: 1, windowMs: 60_000 }, 2); // at most two tracked buckets
    const post = (ip: string) => a.inject({ method: "POST", url: "/orders", remoteAddress: ip });
    expect((await post("203.0.113.1")).statusCode).toBe(200);
    expect((await post("203.0.113.1")).statusCode).toBe(429); // capacity 1 reached
    expect((await post("203.0.113.2")).statusCode).toBe(200); // map is at the cap: [.1, .2]
    expect((await post("203.0.113.3")).statusCode).toBe(200); // full → the oldest window (.1) is evicted
    expect((await post("203.0.113.1")).statusCode).toBe(200); // evicted → a fresh window, not 429
    expect((await post("203.0.113.3")).statusCode).toBe(429); // the newest window is still tracked
    await a.close();
  });
});

describe("500s are logged without secrets", () => {
  test("unhandled_error_is_logged_before_the_500_response", async () => {
    const lines: string[] = [];
    const sink = new Writable({ write(chunk, _e, cb) { lines.push(chunk.toString()); cb(); } });
    const logger = createLogger(sink);
    const a = buildApp({ cfg: {} as any, client: {} as any, db: {} as any, logger });
    const secret = `0x${"ab".repeat(32)}`;
    a.get("/boom", async () => {
      throw new Error(`db down postgres://user:pw@127.0.0.1:55432/ecclab key ${secret}`);
    });
    const r = await a.inject({ method: "GET", url: "/boom" });
    await a.close();
    expect(r.statusCode).toBe(500);
    expect(r.json().code).toBe("TEMPORARILY_UNAVAILABLE");
    const parsed = lines.map((l) => { try { return JSON.parse(l); } catch { return null; } });
    const rec = parsed.find((o) => o?.msg === "unhandled error");
    expect(rec).toMatchObject({ method: "GET", route: "/boom", status: 500 });
    expect(rec.err.name).toBe("Error");
    expect(rec.err.message).toContain("db down");
    expect(rec.err.message).not.toContain(secret); // 32-byte hex is scrubbed
    expect(rec.err.message).not.toContain("pw@"); // DSN password is scrubbed
    expect(JSON.stringify(rec)).not.toMatch(/jwe|authorization|cookie/i); // no request body/headers in the record
  });

  test("the_request_log_never_carries_the_raw_url_or_its_query", async () => {
    const lines: string[] = [];
    const sink = new Writable({ write(chunk, _e, cb) { lines.push(chunk.toString()); cb(); } });
    const logger = createLogger(sink);
    const a = buildApp({ cfg: {} as any, client: {} as any, db: {} as any, logger });
    a.get("/probe", async () => ({ ok: true }));
    const marker = "MARKER-QUERY-VALUE";
    const r = await a.inject({ method: "GET", url: `/probe?token=${marker}` });
    await a.close();
    expect(r.statusCode).toBe(200);
    const all = lines.join("");
    expect(all).not.toContain(marker); // Fastify's own `{ req }` log (raw URL) is off
    expect(all).not.toContain("incoming request");
  });
});

describe("edge nginx config", () => {
  const conf = readFileSync(new URL("../../../../deploy/nginx/edge.conf", import.meta.url), "utf8");
  test("limit_req_applied_to_api_location_keyed_on_real_ip", () => {
    expect(conf).toMatch(/limit_req_zone\s+\$binary_remote_addr\s+zone=api_rl:/);
    const loc = /location\s+\/api\/\s*\{([\s\S]*?)\n\s{4}\}/.exec(conf)?.[1] ?? "";
    expect(loc).toMatch(/limit_req\s+zone=api_rl\b/);
    expect(loc).toMatch(/proxy_set_header\s+X-Forwarded-For\s+\$remote_addr\s*;/);
  });
});
