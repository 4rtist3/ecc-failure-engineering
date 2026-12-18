/** Backend order submission + receiver-key fetch. Idempotent: same order → same orderHash. */
import type { JWK } from "jose";

export interface ReceiverKey { kid: string; jwk: JWK; validUntil: string; }
export type SubmitResult =
  | { ok: true; orderHash: string; status: string }
  | { ok: false; code: string; status: number; message: string };

export async function fetchReceiverKey(baseUrl: string): Promise<ReceiverKey> {
  const res = await fetch(`${baseUrl}/receiver-key`);
  if (!res.ok) throw new Error(`receiver-key ${res.status}`);
  return (await res.json()) as ReceiverKey;
}

export async function submitOrder(baseUrl: string, jwe: string): Promise<SubmitResult> {
  const res = await fetch(`${baseUrl}/orders`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jwe }),
  });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (res.status === 202) return { ok: true, orderHash: String(body.orderHash), status: String(body.status) };
  return { ok: false, code: String(body.code ?? "ERROR"), status: res.status, message: String(body.message ?? "") };
}

/**
 * What the UI may claim about a backend answer.
 *
 * A 202 only means "the backend took the order"; it is not success, and `rejected` is terminal — the
 * relayer only ever picks up `validated` orders and the backend keys orders by orderHash, so the
 * same signed order can never run again. Presenting a rejected order as "submitted" (or offering an
 * idempotent retry of it) would be a lie, hence `accepted: false, retryable: false`.
 */
export type SubmissionOutcome =
  | { accepted: true; orderHash: string; status: string }
  | { accepted: false; message: string; retryable: boolean };

export function submissionOutcome(res: SubmitResult): SubmissionOutcome {
  if (res.ok) {
    if (res.status === "rejected") {
      return {
        accepted: false,
        retryable: false,
        message: "Backend đã từ chối lệnh này (rejected) — lệnh không thể chạy lại; hãy ký một lệnh mới.",
      };
    }
    return { accepted: true, orderHash: res.orderHash, status: res.status };
  }
  if (res.status === 409 || res.code === "ORDER_ALREADY_REJECTED") {
    return {
      accepted: false,
      retryable: false,
      message: "Lệnh này đã bị từ chối trước đó — gửi lại cùng chữ ký không có tác dụng; hãy ký một lệnh mới.",
    };
  }
  return { accepted: false, retryable: true, message: `Backend trả ${res.status} · ${res.code}. Lệnh chưa được nhận.` };
}
