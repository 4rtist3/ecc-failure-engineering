import { describe, expect, it, vi } from "vitest";
import { eventText, loadPoolEvents, orderedTokens, summarize, type PoolEvent } from "./poolEvents.js";
import type { TokenInfo } from "./config.js";

const A: TokenInfo = { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 };
const B: TokenInfo = { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 };
const POOL = "0x0000000000000000000000000000000000000abc" as const;
const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}` as `0x${string}`;

function fakeClient(logs: { swaps: unknown[]; mints: unknown[]; burns: unknown[] }, timestamps: Record<number, number> = {}) {
  const getLogs = vi.fn(async ({ event }: { event: unknown }) => {
    const idx = (event as { name: string }).name === "Swap" ? 0 : (event as { name: string }).name === "Mint" ? 1 : 2;
    return [logs.swaps, logs.mints, logs.burns][idx];
  });
  const getBlock = vi.fn(async ({ blockNumber }: { blockNumber: bigint }) => ({ timestamp: BigInt(timestamps[Number(blockNumber)] ?? 1_700_000_000) }));
  return { getLogs, getBlock };
}

describe("loadPoolEvents", () => {
  it("merges three eth_getLogs, newest first, with block time, and reads each block once", async () => {
    const client = fakeClient({
      swaps: [
        { blockNumber: 12n, transactionHash: tx(1), logIndex: 0, args: { tokenIn: A.address, amountIn: 10n, amountOut: 19n, recipient: "0xrec" } },
        { blockNumber: 12n, transactionHash: tx(2), logIndex: 1, args: { tokenIn: B.address, amountIn: 5n, amountOut: 2n, recipient: "0xrec2" } },
      ],
      mints: [{ blockNumber: 10n, transactionHash: tx(3), logIndex: 0, args: { sender: "0xs", to: "0xlp", amount0: 100n, amount1: 200n, liquidity: 141n } }],
      burns: [],
    }, { 12: 1700000012, 10: 1700000010 });
    const out = await loadPoolEvents(client as unknown as Parameters<typeof loadPoolEvents>[0], POOL, 5n);
    expect(out.map((e) => [e.kind, e.blockNumber.toString(), e.logIndex])).toEqual([
      ["swap", "12", 1], ["swap", "12", 0], ["add", "10", 0],
    ]);
    expect(out[0].time).toBe(1700000012);
    expect(out[2]).toMatchObject({ recipient: "0xlp", amount0: 100n, amount1: 200n, liquidity: 141n });
    expect(client.getBlock).toHaveBeenCalledTimes(2); // blocks 12 and 10 only
    expect(client.getLogs).toHaveBeenCalledTimes(3);
  });

  it("keeps an event whose block could not be read (time null)", async () => {
    const client = { getLogs: vi.fn(async ({ event }: { event: { name: string } }) => event.name === "Burn"
      ? [{ blockNumber: 7n, transactionHash: tx(9), logIndex: 0, args: { sender: "0xs", to: "0xo", amount0: 1n, amount1: 2n, liquidity: 1n } }] : []),
      getBlock: vi.fn(async () => { throw new Error("nope"); }) };
    const [e] = await loadPoolEvents(client as unknown as Parameters<typeof loadPoolEvents>[0], POOL);
    expect(e.kind).toBe("remove");
    expect(e.time).toBeNull();
  });
});

describe("summarize", () => {
  it("counts swaps/adds/removes and volume per token-in (lower-cased address)", () => {
    const ev: PoolEvent[] = [
      { id: "a", kind: "swap", blockNumber: 1n, time: null, txHash: tx(1), logIndex: 0, tokenIn: A.address, amountIn: 10n, amountOut: 1n, recipient: "0xr" },
      { id: "b", kind: "swap", blockNumber: 2n, time: null, txHash: tx(2), logIndex: 0, tokenIn: "0x2222222222222222222222222222222222222222", amountIn: 5n, amountOut: 1n, recipient: "0xr" },
      { id: "c", kind: "swap", blockNumber: 3n, time: null, txHash: tx(3), logIndex: 0, tokenIn: A.address, amountIn: 7n, amountOut: 1n, recipient: "0xr" },
      { id: "d", kind: "add", blockNumber: 4n, time: null, txHash: tx(4), logIndex: 0, recipient: "0xlp" },
      { id: "e", kind: "remove", blockNumber: 5n, time: null, txHash: tx(5), logIndex: 0, recipient: "0xo" },
    ];
    expect(summarize(ev)).toEqual({
      swaps: 3, adds: 1, removes: 1,
      volume: { [A.address]: 17n, [B.address]: 5n },
    });
    expect(summarize([])).toEqual({ swaps: 0, adds: 0, removes: 0, volume: {} });
  });
});

describe("eventText / orderedTokens", () => {
  const swapA: PoolEvent = { id: "a", kind: "swap", blockNumber: 1n, time: null, txHash: tx(1), logIndex: 0, tokenIn: A.address, amountIn: 10n ** 19n, amountOut: 19_900_000n, recipient: "0xr" };
  it("prints a swap as 'in → out' with each token's decimals", () => {
    expect(eventText(swapA, [A, B])).toBe("10 LBA → 19.9 LBB");
  });
  it("follows the pool's token0/token1 order for reserves and mint/burn", () => {
    expect(orderedTokens([A, B], B.address)).toEqual([B, A]);
    expect(orderedTokens([A, B], A.address)).toEqual([A, B]);
    expect(orderedTokens([A, B], undefined)).toEqual([A, B]);
    const mint: PoolEvent = { id: "m", kind: "add", blockNumber: 1n, time: null, txHash: tx(2), logIndex: 0, recipient: "0xlp", amount0: 2_000_000n, amount1: 10n ** 18n };
    expect(eventText(mint, [A, B], B.address)).toBe("+2 LBB +1 LBA");
    expect(eventText({ ...mint, kind: "remove" }, [A, B], B.address)).toBe("−2 LBB −1 LBA");
  });
});
