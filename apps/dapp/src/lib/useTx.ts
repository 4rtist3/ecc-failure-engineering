/** One write + wait-for-receipt, with a typed result. UI code never calls writeContract directly. */
import { useCallback } from "react";
import { usePublicClient, useWriteContract } from "wagmi";
import type { Hash } from "viem";
import { isUserRejection, shortError, type TxResult } from "./tx.js";

/** The exact shape wagmi's writeContractAsync accepts (chain/account are optional there). */
export type TxParams = Parameters<ReturnType<typeof useWriteContract>["writeContractAsync"]>[0];

export const TX_DEADLINE_SECONDS = 600n;

/**
 * `ok: true` ONLY when a receipt exists and its status is `success`. A mined-but-reverted transaction is a
 * failure; a broadcast transaction whose receipt could not be read is `receipt: "unknown"` and keeps its hash,
 * so the UI can say "sent, outcome not known" instead of claiming success. A write call that failed is
 * `"none"` only when the user refused it in the wallet: any other error may have reached the node.
 */
export function useTx() {
  const client = usePublicClient();
  const { writeContractAsync } = useWriteContract();
  const run = useCallback(
    async (p: TxParams): Promise<TxResult> => {
      let hash: Hash;
      try {
        hash = await writeContractAsync(p);
      } catch (e) {
        // Only an explicit refusal proves nothing was broadcast: a transport error can arrive after the node
        // already has the transaction, so anything else stays "unknown" — never "never sent".
        if (isUserRejection(e)) return { ok: false, message: shortError(e), hash: null, receipt: "none" };
        return { ok: false, message: `Chưa rõ giao dịch đã được phát hay chưa: ${shortError(e)}`, hash: null, receipt: "unknown" };
      }
      if (!client) {
        return { ok: false, hash, receipt: "unknown", message: `Đã phát giao dịch ${hash} nhưng không có RPC để đọc receipt — chưa rõ kết quả.` };
      }
      try {
        const receipt = await client.waitForTransactionReceipt({ hash, timeout: 120_000 });
        if (receipt.status === "success") return { ok: true, hash, receipt: "success" };
        return { ok: false, hash, receipt: "reverted", message: `Giao dịch ${hash} đã được mine nhưng revert trên chain — không có gì thay đổi.` };
      } catch (e) {
        return { ok: false, hash, receipt: "unknown", message: `Đã phát giao dịch ${hash} nhưng chưa đọc được receipt: ${shortError(e)}` };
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
