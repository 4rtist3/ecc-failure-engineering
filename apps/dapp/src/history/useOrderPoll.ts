import { useCallback, useEffect, useRef, useState } from "react";
import { fetchOrder } from "../lib/history.js";
import { pollOrder } from "../lib/lifecycle.js";

export interface OrderPoll {
  status: string;
  txHash: string | null;
  reason: string | null;
  /** The last poll failed (backend unreachable). Polling continues with backoff. */
  offline: boolean;
  refresh: () => Promise<void>;
}

/** UI05/UI06: auto-poll one order with backoff until a terminal status. Manual refresh only re-reads
 * the same hash — it never creates a new order. `initialStatus` seeds the status the backend already
 * reported when it accepted the order, so an order that came back terminal is not shown as "waiting". */
export function useOrderPoll(
  orderHash: string | undefined,
  baseUrl: string,
  opts: { baseMs?: number; maxMs?: number; initialStatus?: string } = {},
): OrderPoll {
  const [status, setStatus] = useState(opts.initialStatus ?? "received");
  const [txHash, setTxHash] = useState<string | null>(null);
  const [reason, setReason] = useState<string | null>(null);
  const [offline, setOffline] = useState(false);
  /** Bumped on every hash change. An answer that arrives for an older generation is dropped: the status shown
   *  must always belong to the order currently being watched, never to the previous one. */
  const generation = useRef(0);

  const read = useCallback(
    async (hash: string, expected: number) => {
      try {
        const o = await fetchOrder(baseUrl, hash);
        if (generation.current === expected) {
          setStatus(o.status);
          setTxHash(o.txHash);
          setReason(o.reason);
          setOffline(false);
        }
        return o.status;
      } catch {
        if (generation.current === expected) setOffline(true);
        return null;
      }
    },
    [baseUrl],
  );

  useEffect(() => {
    const mine = ++generation.current;
    if (!orderHash) return;
    let live = true;
    const seed = opts.initialStatus ?? "received";
    // A new hash must never inherit the previous order's status, tx or offline flag.
    setStatus(seed);
    setTxHash(null);
    setReason(null);
    setOffline(false);
    let latest = seed;
    void (async () => {
      const fetchStatus = async (hash: string) => {
        const s = await read(hash, mine);
        if (s !== null && live) latest = s;
        return latest;
      };
      const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
      try {
        for await (const _ of pollOrder(fetchStatus, orderHash, { ...opts, sleep })) {
          if (!live) break;
        }
      } catch {
        if (live) setOffline(true);
      }
    })();
    return () => { live = false; };
  }, [orderHash, read]); // eslint-disable-line react-hooks/exhaustive-deps -- opts are fixed per mount

  const refresh = useCallback(async () => {
    if (orderHash) await read(orderHash, generation.current);
  }, [orderHash, read]);
  return { status, txHash, reason, offline, refresh };
}
