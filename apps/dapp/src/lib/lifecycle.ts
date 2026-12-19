/** Order lifecycle: status view model, success rule (202 is never success), and a backoff poller.
 *
 * received/validated/submitted are in-flight; confirmed is the only success; reverted/rejected are terminal.
 * `pending_unknown` is NOT terminal for the UI: the backend settles it from chain facts later
 * (`pending_unknown → submitted → confirmed|reverted|rejected`, see services/backend/src/relayer/reconcile.ts),
 * so the poller keeps reading it — it only means "never re-send this order". */

export interface StatusView { label: string; terminal: boolean; success: boolean; tone: "ok" | "pending" | "bad" }

export const STATUS_VIEW: Record<string, StatusView> = {
  received: { label: "Đã nhận (chờ xác thực)", terminal: false, success: false, tone: "pending" },
  validated: { label: "Đã xác thực (chờ gửi)", terminal: false, success: false, tone: "pending" },
  submitted: { label: "Đã gửi lên chain (chờ receipt)", terminal: false, success: false, tone: "pending" },
  confirmed: { label: "Thành công", terminal: true, success: true, tone: "ok" },
  reverted: { label: "Giao dịch revert", terminal: true, success: false, tone: "bad" },
  rejected: { label: "Bị từ chối", terminal: true, success: false, tone: "bad" },
  // Bad news, but not final: reconcile may still settle it. Polling continues; nothing is ever re-sent.
  pending_unknown: { label: "Chưa rõ — không gửi lại, vẫn theo dõi", terminal: false, success: false, tone: "bad" },
};

/** Every status the backend can return; a 202 body carrying anything else is a protocol error. */
export const ORDER_STATUSES: string[] = Object.keys(STATUS_VIEW);

export function isSuccess(status: string): boolean {
  return STATUS_VIEW[status]?.success === true;
}

export function statusTone(status: string): StatusView["tone"] {
  return STATUS_VIEW[status]?.tone ?? "pending";
}

export interface PollOpts {
  baseMs?: number;
  maxMs?: number;
  /** Hard horizon: after this many reads of a status that can still change, the poller stops. */
  maxAttempts?: number;
  sleep: (ms: number) => Promise<void>;
}

/** Horizon of one polling session: about 26 minutes at the default backoff (500 ms doubling up to 8 s). */
export const MAX_POLL_ATTEMPTS = 200;

/** Reads the order until a status that can no longer change, or until `maxAttempts` reads were made.
 *  Never re-sends anything: it only GETs by hash. An order that never settles (`pending_unknown` while the
 *  relayer is down) must not keep a tab polling for hours: the caller then says "still unknown — refresh". */
export async function* pollOrder(
  fetchOrder: (hash: string) => Promise<string>,
  hash: string,
  opts: PollOpts,
): AsyncGenerator<string> {
  const base = opts.baseMs ?? 500;
  const max = opts.maxMs ?? 8000;
  const maxAttempts = opts.maxAttempts ?? MAX_POLL_ATTEMPTS;
  let delay = base;
  for (let attempt = 1; ; attempt++) {
    const status = await fetchOrder(hash);
    yield status;
    if (STATUS_VIEW[status]?.terminal || attempt >= maxAttempts) return;
    await opts.sleep(delay);
    delay = Math.min(delay * 2, max);
  }
}
