import { useEffect, useState } from "react";
import { usePublicClient } from "wagmi";
import type { Address, Hex } from "viem";
import { POLL } from "../lib/wagmiQuery.js";
import { loadPoolEvents, type PoolEvent } from "../lib/poolEvents.js";

export type FeedState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; events: PoolEvent[] };

/** Never keep more than this many events in memory: the feed is a window on the pool, not its archive (14B-49). */
export const MAX_FEED_EVENTS = 500;

/** Public pool history (Swap/Mint/Burn) polled from eth_getLogs.
 *  `loadFeed` is a test seam; it receives the block to resume from, exactly like the real loader.
 *  `pool` null = a parent already polls this feed and hands it down: stay idle. */
export function usePoolFeed(pool: Hex | null, loadFeed?: (pool: Hex, fromBlock: bigint) => Promise<PoolEvent[]>) {
  const client = usePublicClient();
  const [feed, setFeed] = useState<FeedState>({ kind: "loading" });
  useEffect(() => {
    if (!client || !pool) return;
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    /** Highest block already merged; undefined = "nothing loaded yet / start over". */
    let lastBlock: bigint | undefined;
    let events: PoolEvent[] = [];
    const run = async () => {
      try {
        // Incremental: only the logs of the blocks that appeared since the last pass are read, so the cost of a
        // poll no longer grows with the whole pool history (14B-49).
        const fromBlock = lastBlock === undefined ? 0n : lastBlock + 1n;
        const fresh = await (loadFeed ? loadFeed(pool, fromBlock) : loadPoolEvents(client as unknown as Pick<import("viem").PublicClient, "getLogs" | "getBlock">, pool as Address, fromBlock));
        if (ctrl.signal.aborted) return;
        for (const e of fresh) if (lastBlock === undefined || e.blockNumber > lastBlock) lastBlock = e.blockNumber;
        // Both lists are newest-first, so prepending keeps that order; `id` (txHash:logIndex) makes a log that a
        // re-read returns twice appear once.
        const seen = new Set<string>();
        const merged: PoolEvent[] = [];
        for (const e of [...fresh, ...events]) {
          if (seen.has(e.id)) continue;
          seen.add(e.id);
          merged.push(e);
        }
        events = merged.slice(0, MAX_FEED_EVENTS);
        setFeed({ kind: "ready", events });
      } catch (e) {
        if (ctrl.signal.aborted) return;
        // The outage may hide a chain reset (anvil restart): resume from block 0 on the next pass instead of
        // asking for blocks that no longer exist.
        lastBlock = undefined;
        events = [];
        setFeed({ kind: "error", message: (e as Error).message });
      } finally {
        if (!ctrl.signal.aborted) timer = setTimeout(() => void run(), POLL.refetchInterval);
      }
    };
    void run();
    return () => { ctrl.abort(); if (timer) clearTimeout(timer); };
  }, [client, pool, loadFeed]);
  return feed;
}
