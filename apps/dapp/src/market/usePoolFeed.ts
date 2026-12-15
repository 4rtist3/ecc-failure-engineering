import { useEffect, useState } from "react";
import { usePublicClient } from "wagmi";
import type { Address, Hex } from "viem";
import { POLL } from "../lib/wagmiQuery.js";
import { loadPoolEvents, type PoolEvent } from "../lib/poolEvents.js";

export type FeedState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; events: PoolEvent[] };

/** Public pool history (Swap/Mint/Burn) polled from eth_getLogs. `loadFeed` is a test seam. */
export function usePoolFeed(pool: Hex, loadFeed?: (pool: Hex) => Promise<PoolEvent[]>) {
  const client = usePublicClient();
  const [feed, setFeed] = useState<FeedState>({ kind: "loading" });
  useEffect(() => {
    if (!client) return;
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async () => {
      try {
        const events = await (loadFeed ? loadFeed(pool) : loadPoolEvents(client as unknown as Pick<import("viem").PublicClient, "getLogs" | "getBlock">, pool as Address));
        if (!ctrl.signal.aborted) setFeed({ kind: "ready", events });
      } catch (e) {
        if (!ctrl.signal.aborted) setFeed({ kind: "error", message: (e as Error).message });
      } finally {
        if (!ctrl.signal.aborted) timer = setTimeout(() => void run(), POLL.refetchInterval);
      }
    };
    void run();
    return () => { ctrl.abort(); if (timer) clearTimeout(timer); };
  }, [client, pool, loadFeed]);
  return feed;
}
