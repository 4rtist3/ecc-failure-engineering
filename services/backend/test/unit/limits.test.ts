import { describe, expect, test } from "vitest";
import { readFileSync } from "node:fs";
import { buildApp } from "../../src/api/app.js";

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

describe("edge nginx config", () => {
  const conf = readFileSync(new URL("../../../../deploy/nginx/edge.conf", import.meta.url), "utf8");
  test("limit_req_applied_to_api_location_keyed_on_real_ip", () => {
    expect(conf).toMatch(/limit_req_zone\s+\$binary_remote_addr\s+zone=api_rl:/);
    const loc = /location\s+\/api\/\s*\{([\s\S]*?)\n\s{4}\}/.exec(conf)?.[1] ?? "";
    expect(loc).toMatch(/limit_req\s+zone=api_rl\b/);
    expect(loc).toMatch(/proxy_set_header\s+X-Forwarded-For\s+\$remote_addr\s*;/);
  });
});
