import { describe, expect, it } from "vitest";
import { ConfigError, fetchConfig, parseConfig } from "./config.js";

const OK = {
  chainId: 31337, profile: "standard", router: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  pool: "0x0000000000000000000000000000000000000abc", faucet: "0x0000000000000000000000000000000000000def",
  tokenA: { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
};

describe("parseConfig", () => {
  it("normalises addresses and keeps the operator profile", () => {
    const c = parseConfig(OK);
    expect(c.profile).toBe("standard");
    expect(c.router).toBe("0x5FbDB2315678afecb367f032d93F642f64180aa3");
    expect(c.tokenB.decimals).toBe(6);
  });
  it.each(["D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy", "fixed"])("accepts the %s profile as data only", (p) => {
    expect(parseConfig({ ...OK, profile: p }).profile).toBe(p);
  });
  it.each([
    ["missing faucet", { ...OK, faucet: undefined }],
    ["unknown profile", { ...OK, profile: "evil" }],
    ["bad router", { ...OK, router: "0x1234" }],
    ["token decimals", { ...OK, tokenA: { ...OK.tokenA, decimals: "18" } }],
    ["same token twice", { ...OK, tokenB: OK.tokenA }],
    ["not an object", null],
  ])("rejects %s instead of mounting a broken swap form", (_n, b) => {
    expect(() => parseConfig(b)).toThrow(ConfigError);
  });
});

describe("fetchConfig", () => {
  it("turns a non-2xx into ConfigError", async () => {
    const fetchMock = vi.fn(async (_url: string) => new Response("nope", { status: 503 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(fetchConfig("http://api")).rejects.toThrow(/503/);
    expect(fetchMock.mock.calls[0][0]).toBe("http://api/config");
    vi.unstubAllGlobals();
  });
});
