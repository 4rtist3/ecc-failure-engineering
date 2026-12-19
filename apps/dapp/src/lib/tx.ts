/** Transaction outcome + a short, user-facing error (never a stack trace). */
import type { Hash } from "viem";

/**
 * What is known about a broadcast transaction:
 * - `success`  — a receipt exists and `status === "success"` (the ONLY outcome that may be called "done");
 * - `reverted` — a receipt exists and `status === "reverted"`;
 * - `unknown`  — the transaction was broadcast (a hash exists) but no receipt could be read;
 * - `none`     — nothing was broadcast (the wallet/RPC refused the write).
 */
export type TxReceipt = "success" | "reverted" | "unknown" | "none";

export type TxResult =
  | { ok: true; hash: Hash; receipt: "success" }
  | { ok: false; message: string; hash: null; receipt: "none" }
  | { ok: false; message: string; hash: Hash; receipt: "reverted" | "unknown" };

export function shortError(e: unknown): string {
  const x = e as { shortMessage?: string; message?: string } | null;
  const msg = String(x?.shortMessage ?? x?.message ?? e ?? "lỗi không xác định");
  if (/user reject|rejected the request|denied signature|UserRejected/i.test(msg)) return "Bạn đã từ chối giao dịch trong ví.";
  const custom = msg.match(/custom error '([^']+)'/i) ?? msg.match(/reverted with reason string '([^']+)'/i);
  if (custom) return `Hợp đồng từ chối: ${custom[1].slice(0, 120)}`;
  return msg.length > 160 ? `${msg.slice(0, 157)}…` : msg;
}
