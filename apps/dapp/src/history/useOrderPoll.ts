import { useCallback, useEffect, useRef, useState } from "react";
import { fetchOrder } from "../lib/history.js";
import { STATUS_VIEW, pollOrder } from "../lib/lifecycle.js";

export interface OrderPoll {
  status: string;
  txHash: string | null;
  reason: string | null;
  /** The last poll failed (backend unreachable). Polling continues with backoff. */
  offline: boolean;
  /** Auto-polling reached its horizon while the order could still change: the status shown is the last known one. */
  stalled: boolean;
  refresh: () => Promise<void>;
}

/** UI05/UI06: auto-poll one order with backoff until a terminal status. Manual refresh only re-reads
 * the same hash — it never creates a new order. `initialStatus` seeds the status the backend already
 * reported when it accepted the order, so an order that came back terminal is not shown as "waiting". */
export function useOrderPoll(
  orderHash: string | undefined,
  baseUrl: string,
  opts: { baseMs?: number; maxMs?: number; maxAttempts?: number; initialStatus?: string } = {},
): OrderPoll {
  const [status, setStatus] = useState(opts.initialStatus ?? "received");
  const [txHash, setTxHash] = useState<string | null>(null);
  const [reason, setReason] = useState<string | null>(null);
  const [offline, setOffline] = useState(false);
  const [stalled, setStalled] = useState(false);
  /** Bumped on every hash change. An answer that arrives for an older generation is dropped: the status shown
   *  must always belong to the order currently being watched, never to the previous one. */
  const generation = useRef(0);

  const read = useCallback(
    async (hash: string, expected: number, signal?: AbortSignal) => {
      try {
        const o = await fetchOrder(baseUrl, hash, signal);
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
    const seed = opts.initialStatus ?? "received";
    // A new hash — or NO hash at all — must never inherit the previous order's status, tx, offline or stalled flag.
    setStatus(seed);
    setTxHash(null);
    setReason(null);
    setOffline(false);
    setStalled(false);
    if (!orderHash) return;
    let live = true;
    let latest = seed;
    const ctrl = new AbortController();
    // Every pending backoff sleep is tracked, so cleanup can cancel them: a timer left running kept the closure
    // (and the generator) alive for up to 8 s and then fired ONE more GET for a hash nobody watches (14B-50).
    const timers = new Set<ReturnType<typeof setTimeout>>();
    const sleep = (ms: number) =>
      new Promise<void>((r) => {
        if (!live) { r(); return; } // cleanup already ran: do not leave a new timer behind
        const t = setTimeout(() => { timers.delete(t); r(); }, ms);
        timers.add(t);
      });
    void (async () => {
      const fetchStatus = async (hash: string) => {
        if (!live) return latest; // an answer that lands after cleanup must never trigger one more GET
        const s = await read(hash, mine, ctrl.signal);
        if (s !== null && live) latest = s;
        return latest;
      };
      try {
        for await (const _ of pollOrder(fetchStatus, orderHash, { ...opts, sleep })) {
          if (!live) break;
        }
        // The generator returns only on a terminal status or at its horizon: a last status that can still
        // change means the order never settled, so say so instead of polling this tab for the rest of its life.
        if (live && !STATUS_VIEW[latest]?.terminal) setStalled(true);
      } catch {
        if (live) setOffline(true);
      }
    })();
    return () => {
      live = false;
      ctrl.abort();
      for (const t of timers) clearTimeout(t);
      timers.clear();
    };
  }, [orderHash, read]); // eslint-disable-line react-hooks/exhaustive-deps -- opts is a NEW object on every render: depending on it would restart the poll each render. Its values are read once per hash, and the poller re-reads the backend immediately anyway.

  const refresh = useCallback(async () => {
    if (!orderHash) return;
    const expected = generation.current;
    const s = await read(orderHash, expected);
    // `read` drops its own writes when the hash changed meanwhile; clearing `stalled` obeys the same guard, or a
    // late answer for the previous order would silently clear the CURRENT order's "still unsettled" warning.
    if (generation.current === expected && s !== null && STATUS_VIEW[s]?.terminal) setStalled(false);
  }, [orderHash, read]);
  return { status, txHash, reason, offline, stalled, refresh };
}
