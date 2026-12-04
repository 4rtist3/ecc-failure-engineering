import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { buildApp } from "../src/api/app.js";
import { makeClient } from "../src/chain.js";
import { loadConfig, type AppConfig } from "../src/config.js";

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

describe("CORS (local dev only)", () => {
  test("reflects a localhost origin on a normal GET", async () => {
    const r = await app.inject({ method: "GET", url: "/config", headers: { origin: "http://127.0.0.1:5173" } });
    expect(r.statusCode).toBe(200);
    expect(r.headers["access-control-allow-origin"]).toBe("http://127.0.0.1:5173");
    expect(r.headers["vary"]).toContain("Origin");
  });

  test("answers an OPTIONS preflight with 204 and the allowed methods", async () => {
    const r = await app.inject({
      method: "OPTIONS",
      url: "/orders",
      headers: { origin: "http://localhost:5173", "access-control-request-method": "POST" },
    });
    expect(r.statusCode).toBe(204);
    expect(r.headers["access-control-allow-origin"]).toBe("http://localhost:5173");
    expect(r.headers["access-control-allow-methods"]).toContain("POST");
  });

  test("does NOT reflect a non-localhost origin", async () => {
    const r = await app.inject({ method: "GET", url: "/config", headers: { origin: "http://evil.example.com" } });
    expect(r.statusCode).toBe(200);
    expect(r.headers["access-control-allow-origin"]).toBeUndefined();
  });
});
