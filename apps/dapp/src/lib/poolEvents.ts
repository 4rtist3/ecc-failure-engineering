/** Public pool history read straight from the chain (Swap / Mint / Burn logs of the pool). */

import type { Address, PublicClient } from "viem";
import { formatUnits } from "./amount.js";
import { poolEventsAbi } from "../abis.js";
import type { TokenInfo } from "./config.js";
import { poolOrder } from "./liquidity.js";

export interface PoolEvent {
  id: string;
  kind: "swap" | "add" | "remove";
  blockNumber: bigint;
  /** Unix seconds; null when the block could not be read. */
  time: number | null;
  txHash: string;
  logIndex: number;
  /** Swap only */
  tokenIn?: Address;
  amountIn?: bigint;
  amountOut?: bigint;
  recipient: string;
  /** Mint / Burn only (pool order) */
  amount0?: bigint;
  amount1?: bigint;
  liquidity?: bigint;
}

type Client = Pick<PublicClient, "getLogs" | "getBlock">;

/**
 * A block's timestamp never changes, so one module-level cache serves every poll: re-reading eth_getBlock for
 * every block of the whole pool history every 4 s was pure waste (14B-49). Only a SUCCESSFUL read is cached —
 * a transient RPC failure must not pin "unknown" forever.
 */
const MAX_CACHED_BLOCKS = 4_096;
const blockTimes = new Map<bigint, number>();

async function blockTime(client: Client, block: bigint): Promise<number | null> {
  const hit = blockTimes.get(block);
  if (hit !== undefined) return hit;
  try {
    const t = Number((await client.getBlock({ blockNumber: block })).timestamp);
    // Map iterates in insertion order: drop the oldest entries instead of growing without bound.
    while (blockTimes.size >= MAX_CACHED_BLOCKS) {
      const oldest = blockTimes.keys().next();
      if (oldest.done) break;
      blockTimes.delete(oldest.value);
    }
    blockTimes.set(block, t);
    return t;
  } catch {
    return null;
  }
}

/** Every pool log from `fromBlock` to the head, newest first. One eth_getLogs per event type. */
export async function loadPoolEvents(client: Client, pool: Address, fromBlock = 0n): Promise<PoolEvent[]> {
  const common = { address: pool, fromBlock, toBlock: "latest" as const };
  const [swaps, mints, burns] = await Promise.all([
    client.getLogs({ ...common, event: poolEventsAbi[0] }),
    client.getLogs({ ...common, event: poolEventsAbi[1] }),
    client.getLogs({ ...common, event: poolEventsAbi[2] }),
  ]);
  const blocks = [...new Set([...swaps, ...mints, ...burns].map((l) => l.blockNumber))].filter((b) => b !== null) as bigint[];
  const times = new Map<bigint, number | null>();
  await Promise.all(blocks.map(async (b) => { times.set(b, await blockTime(client, b)); }));
  const time = (b: bigint | null) => (b === null ? null : times.get(b) ?? null);
  const events: PoolEvent[] = [
    ...swaps.map((l): PoolEvent => ({
      id: `${l.transactionHash}:${l.logIndex}`, kind: "swap", blockNumber: l.blockNumber ?? 0n, time: time(l.blockNumber),
      txHash: l.transactionHash ?? "0x", logIndex: l.logIndex ?? 0, tokenIn: l.args.tokenIn, amountIn: l.args.amountIn,
      amountOut: l.args.amountOut, recipient: l.args.recipient ?? "",
    })),
    ...mints.map((l): PoolEvent => ({
      id: `${l.transactionHash}:${l.logIndex}`, kind: "add", blockNumber: l.blockNumber ?? 0n, time: time(l.blockNumber),
      txHash: l.transactionHash ?? "0x", logIndex: l.logIndex ?? 0, recipient: l.args.to ?? "", amount0: l.args.amount0,
      amount1: l.args.amount1, liquidity: l.args.liquidity,
    })),
    ...burns.map((l): PoolEvent => ({
      id: `${l.transactionHash}:${l.logIndex}`, kind: "remove", blockNumber: l.blockNumber ?? 0n, time: time(l.blockNumber),
      txHash: l.transactionHash ?? "0x", logIndex: l.logIndex ?? 0, recipient: l.args.to ?? "", amount0: l.args.amount0,
      amount1: l.args.amount1, liquidity: l.args.liquidity,
    })),
  ];
  return events.sort((a, b) => (a.blockNumber === b.blockNumber ? b.logIndex - a.logIndex : Number(b.blockNumber - a.blockNumber)));
}

/** Which of the two tokens was sold; null for a mint/burn or an unknown address. */
export function tokenInOf(e: PoolEvent, tokens: [TokenInfo, TokenInfo]): TokenInfo | null {
  if (e.kind !== "swap" || !e.tokenIn) return null;
  return tokens.find((t) => t.address.toLowerCase() === e.tokenIn!.toLowerCase()) ?? null;
}

/** The pair in pool order (token0 first) — same ordering the reserves use. */
export function orderedTokens(tokens: [TokenInfo, TokenInfo], token0?: string): [TokenInfo, TokenInfo] {
  return poolOrder(token0, tokens);
}

/** Text for the feed row: "10 LBA → 19.9 LBB" or "+100 LBA +200 LBB · LP 141". */
export function eventText(e: PoolEvent, tokens: [TokenInfo, TokenInfo], token0?: string): string {
  const [a, b] = orderedTokens(tokens, token0);
  if (e.kind === "swap") {
    const inn = tokenInOf(e, tokens);
    const out = inn && inn.address === a.address ? b : a;
    return `${formatUnits(e.amountIn ?? 0n, inn?.decimals ?? 18)} ${inn?.symbol ?? "?"} → ${formatUnits(e.amountOut ?? 0n, out.decimals)} ${out.symbol}`;
  }
  const sign = e.kind === "add" ? "+" : "−";
  return `${sign}${formatUnits(e.amount0 ?? 0n, a.decimals)} ${a.symbol} ${sign}${formatUnits(e.amount1 ?? 0n, b.decimals)} ${b.symbol}`;
}

