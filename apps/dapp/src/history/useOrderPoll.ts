import { useCallback, useEffect, useState } from "react";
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
 * the same hash — it never creates a new order. */
export function useOrderPoll(orderHash: string | undefined, baseUrl: string, opts: { baseMs?: number; maxMs?: number } = {}): OrderPoll {
  const [status, setStatus] = useState("received");
  const [txHash, setTxHash] = useState<string | null>(null);
  const [reason, setReason] = useState<string | null>(null);
  const [offline, setOffline] = useState(false);

  const read = useCallback(
    async (hash: string) => {
      try {
        const o = await fetchOrder(baseUrl, hash);
        setStatus(o.status);
        setTxHash(o.txHash);
        setReason(o.reason);
        setOffline(false);
        return o.status;
      } catch {
        setOffline(true);
        return null;
      }
    },
    [baseUrl],
  );

  useEffect(() => {
    if (!orderHash) return;
    let live = true;
    let latest = "received";
    void (async () => {
      const fetchStatus = async (hash: string) => {
        const s = await read(hash);
        if (s !== null) latest = s;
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

  const refresh = useCallback(async () => { if (orderHash) await read(orderHash); }, [orderHash, read]);
  return { status, txHash, reason, offline, refresh };
}
