/** One write + wait-for-receipt, with a typed result. UI code never calls writeContract directly. */
import { useCallback } from "react";
import { usePublicClient, useWriteContract } from "wagmi";
import { shortError, type TxResult } from "./tx.js";

/** The exact shape wagmi's writeContractAsync accepts (chain/account are optional there). */
export type TxParams = Parameters<ReturnType<typeof useWriteContract>["writeContractAsync"]>[0];

export const TX_DEADLINE_SECONDS = 600n;

export function useTx() {
  const client = usePublicClient();
  const { writeContractAsync } = useWriteContract();
  const run = useCallback(
    async (p: TxParams): Promise<TxResult> => {
      try {
        const hash = await writeContractAsync(p);
        if (client) await client.waitForTransactionReceipt({ hash, timeout: 120_000 });
        return { ok: true, hash };
      } catch (e) {
        return { ok: false, message: shortError(e) };
      }
    },
    [client, writeContractAsync],
  );
  /** On-chain deadline (block timestamp + 10 min). Falls back to the wall clock without an RPC. */
  const deadline = useCallback(async () => {
    const now = client ? (await client.getBlock()).timestamp : BigInt(Math.floor(Date.now() / 1000));
    return now + TX_DEADLINE_SECONDS;
  }, [client]);
  return { run, deadline };
}
