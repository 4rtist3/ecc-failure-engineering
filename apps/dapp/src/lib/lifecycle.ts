/** Order lifecycle: status view model, success rule (202 is never success), and a backoff poller.
 * received/validated/submitted are in-flight; confirmed is the only success; reverted/rejected/
 * pending_unknown are terminal. pending_unknown never triggers a resubmit. */

export interface StatusView { label: string; terminal: boolean; success: boolean; tone: "ok" | "pending" | "bad" }

export const STATUS_VIEW: Record<string, StatusView> = {
  received: { label: "Đã nhận (chờ xác thực)", terminal: false, success: false, tone: "pending" },
  validated: { label: "Đã xác thực (chờ gửi)", terminal: false, success: false, tone: "pending" },
  submitted: { label: "Đã gửi lên chain (chờ receipt)", terminal: false, success: false, tone: "pending" },
  confirmed: { label: "Thành công", terminal: true, success: true, tone: "ok" },
  reverted: { label: "Giao dịch revert", terminal: true, success: false, tone: "bad" },
  rejected: { label: "Bị từ chối", terminal: true, success: false, tone: "bad" },
  pending_unknown: { label: "Chưa rõ — không gửi lại", terminal: true, success: false, tone: "bad" },
};

export function isSuccess(status: string): boolean {
  return STATUS_VIEW[status]?.success === true;
}

export function statusTone(status: string): StatusView["tone"] {
  return STATUS_VIEW[status]?.tone ?? "pending";
}

export interface PollOpts {
  baseMs?: number;
  maxMs?: number;
  sleep: (ms: number) => Promise<void>;
}

export async function* pollOrder(
  fetchOrder: (hash: string) => Promise<string>,
  hash: string,
  opts: PollOpts,
): AsyncGenerator<string> {
  const base = opts.baseMs ?? 500;
  const max = opts.maxMs ?? 8000;
  let delay = base;
  while (true) {
    const status = await fetchOrder(hash);
    yield status;
    if (STATUS_VIEW[status]?.terminal) return;
    await opts.sleep(delay);
    delay = Math.min(delay * 2, max);
  }
}
