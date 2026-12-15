/** Transaction outcome + a short, user-facing error (never a stack trace). */
import type { Hash } from "viem";

export type TxResult = { ok: true; hash: Hash } | { ok: false; message: string };

export function shortError(e: unknown): string {
  const x = e as { shortMessage?: string; message?: string } | null;
  const msg = String(x?.shortMessage ?? x?.message ?? e ?? "lỗi không xác định");
  if (/user reject|rejected the request|denied signature|UserRejected/i.test(msg)) return "Bạn đã từ chối giao dịch trong ví.";
  const custom = msg.match(/custom error '([^']+)'/i) ?? msg.match(/reverted with reason string '([^']+)'/i);
  if (custom) return `Hợp đồng từ chối: ${custom[1].slice(0, 120)}`;
  return msg.length > 160 ? `${msg.slice(0, 157)}…` : msg;
}
