import { beforeEach, describe, expect, it, vi } from "vitest";
import { fetchOrders } from "../lib/history.js";
import { challengeMessage, login, logout, sessionStore } from "./useSession.js";

const ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const HASH = `0x${"ab".repeat(32)}`;
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

beforeEach(() => logout());

describe("session login", () => {
  it("signs_challenge_and_stores_token", async () => {
    const calls: { url: string; body: any }[] = [];
    const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: JSON.parse(String(init?.body)) });
      return url.endsWith("/auth/challenge") ? json({ nonce: "n0nce", exp: 1900000000 }) : json({ token: "jwt.token.value" });
    });
    const signMessage = vi.fn(async (_m: string) => `0x${"11".repeat(65)}`);
    await login({ baseUrl: "http://b", address: ADDR, signMessage, fetchImpl: fetchImpl as any });

    // identical bytes to the backend's challengeMessage (address lower-cased)
    const expected = `ecclab login\naddress: ${ADDR.toLowerCase()}\nnonce: n0nce\nexpires: 1900000000`;
    expect(challengeMessage(ADDR, { nonce: "n0nce", exp: 1900000000 })).toBe(expected);
    expect(signMessage).toHaveBeenCalledWith(expected);
    expect(calls[0]).toEqual({ url: "http://b/auth/challenge", body: { address: ADDR } });
    expect(calls[1]).toEqual({ url: "http://b/auth/token", body: { address: ADDR, signature: `0x${"11".repeat(65)}` } });
    expect(sessionStore.getSnapshot().token).toBe("jwt.token.value");
    logout();
    expect(sessionStore.getSnapshot().token).toBeNull();
  });

  it("history_call_sends_bearer", async () => {
    const fetchImpl = vi.fn(async (url: string) => (url.endsWith("/auth/challenge") ? json({ nonce: "n", exp: 1 }) : json({ token: "T123" })));
    await login({ baseUrl: "http://b", address: ADDR, signMessage: async () => `0x${"22".repeat(65)}`, fetchImpl: fetchImpl as any });
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ items: [{ orderHash: HASH, status: "received" }] }));
    await fetchOrders("http://b", ADDR);
    expect((spy.mock.calls[0][1]?.headers as Record<string, string>).Authorization).toBe("Bearer T123");
    spy.mockRestore();
  });

  it("no_token_before_login", async () => {
    expect(sessionStore.getSnapshot()).toEqual({ token: null, address: null });
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(json({ items: [] }));
    await fetchOrders("http://b", ADDR);
    const headers = (spy.mock.calls[0][1]?.headers ?? {}) as Record<string, string>;
    expect(headers.Authorization).toBeUndefined();
    spy.mockRestore();
  });

  it("failed_login_leaves_store_empty", async () => {
    const fetchImpl = vi.fn(async (url: string) => (url.endsWith("/auth/challenge") ? json({ nonce: "n", exp: 1 }) : json({}, 401)));
    await expect(login({ baseUrl: "http://b", address: ADDR, signMessage: async () => `0x${"22".repeat(65)}`, fetchImpl: fetchImpl as any })).rejects.toThrow();
    expect(sessionStore.getSnapshot().token).toBeNull();
  });

  it("14B-51: a relative baseUrl (the edge build serves /api) reports the real HTTP status, never 'Invalid URL'", async () => {
    const fetchImpl = vi.fn(async () => json({}, 401));
    await expect(login({ baseUrl: "/api", address: ADDR, signMessage: async () => `0x${"22".repeat(65)}`, fetchImpl: fetchImpl as any }))
      .rejects.toThrow(/auth\/challenge trả HTTP 401/);
  });
});
