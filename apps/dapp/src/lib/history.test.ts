import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchOrder, fetchOrders, parseOrder, shortHex } from "./history.js";

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const H = "0x" + "ab".repeat(32);
const T = "0x" + "cd".repeat(32);
const row = { orderHash: H, status: "confirmed", amountIn: "1000", amountOut: "990", txHash: T, reason: null, createdAt: "2026-12-07T00:00:00Z" };

afterEach(() => vi.unstubAllGlobals());

describe("order history client", () => {
  it("parses the owner list and drops malformed rows", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ items: [row, { junk: 1 }, { ...row, orderHash: "0xnope" }] }))));
    const items = await fetchOrders("http://api", OWNER);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ orderHash: H, status: "confirmed", txHash: T, amountIn: "1000" });
  });
  it("surfaces HTTP and shape errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 500 })));
    await expect(fetchOrders("http://api", OWNER)).rejects.toThrow(/500/);
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ items: "no" }))));
    await expect(fetchOrders("http://api", OWNER)).rejects.toThrow(/không hợp lệ/);
    await expect(fetchOrder("http://api", "0xdead")).rejects.toThrow(); // not a hash
  });
  it("reads one order by hash (the manual-refresh path)", async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ ...row, status: "reverted", reason: "InsufficientOutput" })));
    vi.stubGlobal("fetch", f);
    const o = await fetchOrder("http://api", H);
    expect(f).toHaveBeenCalledWith(`http://api/orders/${H}`);
    expect(o).toMatchObject({ status: "reverted", reason: "InsufficientOutput" });
  });
  it("parseOrder rejects non-orders; shortHex keeps both ends", () => {
    expect(parseOrder({ status: "confirmed" })).toBeNull();
    expect(parseOrder("0xabc")).toBeNull();
    expect(shortHex(H)).toBe(`0xababab…ababab`);
  });
});
