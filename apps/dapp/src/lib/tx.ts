/** Transaction outcome + a short, user-facing error (never a stack trace). */
import type { Hash } from "viem";

/**
 * What is known about a broadcast transaction:
 * - `success`  — a receipt exists and `status === "success"` (the ONLY outcome that may be called "done");
 * - `reverted` — a receipt exists and `status === "reverted"`;
 * - `unknown`  — no receipt could be read: either a hash exists but the receipt is missing, or the write call
 *                failed in a way that does not prove nothing was broadcast (a transport error can arrive after
 *                the node already has the transaction);
 * - `none`     — the user refused in the wallet, so nothing was broadcast.
 */
export type TxReceipt = "success" | "reverted" | "unknown" | "none";

export type TxResult =
  | { ok: true; hash: Hash; receipt: "success" }
  | { ok: false; message: string; hash: null; receipt: "none" | "unknown" }
  | { ok: false; message: string; hash: Hash; receipt: "reverted" | "unknown" };

const messageOf = (e: unknown): string => {
  const x = e as { shortMessage?: string; message?: string } | null;
  return String(x?.shortMessage ?? x?.message ?? e ?? "lỗi không xác định");
};

/** True only for an explicit refusal in the wallet — the one write error that proves nothing was broadcast. */
export function isUserRejection(e: unknown): boolean {
  const name = String((e as { name?: string } | null)?.name ?? "");
  return /user reject|rejected the request|denied signature|UserRejected/i.test(messageOf(e)) || /UserRejected/i.test(name);
}

export function shortError(e: unknown): string {
  const msg = messageOf(e);
  if (isUserRejection(e)) return "Bạn đã từ chối giao dịch trong ví.";
  const custom = msg.match(/custom error '([^']+)'/i) ?? msg.match(/reverted with reason string '([^']+)'/i);
  if (custom) return `Hợp đồng từ chối: ${custom[1].slice(0, 120)}`;
  return msg.length > 160 ? `${msg.slice(0, 157)}…` : msg;
}
