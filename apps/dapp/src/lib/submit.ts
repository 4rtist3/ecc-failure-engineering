/** Backend order submission + receiver-key fetch. Idempotent: same order → same orderHash. */
import type { JWK } from "jose";
import { ORDER_STATUSES } from "./lifecycle.js";

export interface ReceiverKey { kid: string; jwk: JWK; /** null = the backend knows no end (the key row has no retire_after). */ validUntil: string | null; }

export type SubmitResult =
  | { ok: true; orderHash: string; status: string }
  | { ok: false; code: string; status: number; message: string };

/** An order hash is a 32-byte hex string; anything else cannot be compared with anything. */
const ORDER_HASH = /^0x[0-9a-fA-F]{64}$/;

/** base64url alphabet: `Buffer.from(str, "base64url")` silently drops anything else, so a malformed coordinate
 *  would be accepted as a "valid" key and only fail deep inside jose. */
const B64URL = /^[A-Za-z0-9_-]+$/;

/** The backend answers 202 with `{orderHash, status}` and nothing else; a body that does not fit is a protocol error. */
export const PROTOCOL_ERROR = "PROTOCOL_ERROR";

/**
 * What the DApp is willing to encrypt to (14B-60): a P-256 public key with canonical base64url coordinates and,
 * when the backend states one, a validity that has not passed. Sealing an order to a retired key only earns a
 * rejection after the user has already signed, so it is refused here instead.
 */
export function parseReceiverKey(body: unknown): ReceiverKey {
  const x = body as { kid?: unknown; jwk?: { kty?: unknown; crv?: unknown; x?: unknown; y?: unknown } | null; validUntil?: unknown } | null;
  const jwk = x?.jwk;
  if (!x || typeof x.kid !== "string" || !jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" ||
      typeof jwk.x !== "string" || typeof jwk.y !== "string" || !B64URL.test(jwk.x) || !B64URL.test(jwk.y)) {
    throw new Error("receiver-key không hợp lệ (cần kty EC, crv P-256, toạ độ x/y base64url)");
  }
  const raw = x.validUntil ?? null;
  if (raw !== null && typeof raw !== "string") throw new Error("receiver-key: validUntil không hợp lệ");
  const validUntil: string | null = raw;
  if (validUntil !== null) {
    const until = Date.parse(validUntil);
    if (Number.isNaN(until)) throw new Error("receiver-key: validUntil không hợp lệ");
    if (until <= Date.now()) throw new Error("receiver-key đã hết hạn — tải lại trang để lấy khoá mới");
  }
  return { kid: x.kid, jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, validUntil };
}

export async function fetchReceiverKey(baseUrl: string, signal?: AbortSignal): Promise<ReceiverKey> {
  const url = `${baseUrl}/receiver-key`;
  const res = await (signal ? fetch(url, { signal }) : fetch(url));
  if (!res.ok) throw new Error(`receiver-key ${res.status}`);
  return parseReceiverKey(await res.json());
}

export async function submitOrder(baseUrl: string, jwe: string, signal?: AbortSignal): Promise<SubmitResult> {
  // The options object stays INSIDE the fetch call on purpose: `lab/tests/test_ops_config.py` resolves every
  // request from the `method` key that sits in a call argument, so a `RequestInit` held in a variable would
  // make this POST invisible to that guard (it fails loudly instead of passing silently).
  const res = await fetch(`${baseUrl}/orders`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jwe }),
    ...(signal ? { signal } : {}),
  });
  const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (res.status === 202) {
    const orderHash = typeof body?.orderHash === "string" ? body.orderHash : "";
    const status = typeof body?.status === "string" ? body.status : "";
    // N01: never turn a malformed 202 into a truthy "undefined" hash — two such answers would compare equal.
    if (!ORDER_HASH.test(orderHash) || !ORDER_STATUSES.includes(status)) {
      return {
        ok: false, code: PROTOCOL_ERROR, status: 202,
        message: "Backend trả 202 nhưng body không hợp lệ (orderHash phải là 32 byte hex, status phải là trạng thái lệnh đã biết).",
      };
    }
    return { ok: true, orderHash, status };
  }
  return {
    ok: false,
    code: typeof body?.code === "string" ? body.code : "ERROR",
    status: res.status,
    message: typeof body?.message === "string" ? body.message : "",
  };
}

/**
 * What the UI may claim about a backend answer.
 *
 * A 202 only means "the backend took the order"; it is not success, and `rejected` is terminal for as long as
 * the backend still holds the record (the relayer prunes rejected orders after a retention window, which frees
 * the order-hash key — see `services/backend/src/db/prune.ts`), so the promise is limited to that window.
 * Presenting a rejected order as "submitted" (or offering an idempotent retry of it) would be a lie, hence
 * `accepted: false, retryable: false`.
 *
 * `expectedDigest` (the EIP-712 digest of the order we signed) makes a 202 whose hash is NOT that digest a
 * protocol error: the backend would have keyed a different order, so this answer says nothing about ours.
 */
export type SubmissionOutcome =
  | { accepted: true; orderHash: string; status: string }
  | { accepted: false; message: string; retryable: boolean };

const REJECTED_RETENTION =
  "trong thời gian backend còn lưu bản ghi lệnh bị từ chối (hiện là 7 ngày) gửi lại cùng chữ ký không có tác dụng; hãy ký một lệnh mới.";

export function submissionOutcome(res: SubmitResult, expectedDigest?: string): SubmissionOutcome {
  if (res.ok) {
    if (res.status === "rejected") {
      return { accepted: false, retryable: false, message: `Backend đã từ chối lệnh này (rejected) — ${REJECTED_RETENTION}` };
    }
    if (expectedDigest && res.orderHash.toLowerCase() !== expectedDigest.toLowerCase()) {
      return {
        accepted: false, retryable: true,
        message: `Backend trả order hash ${res.orderHash} khác digest của lệnh đã ký — không thể coi là lệnh này đã được nhận.`,
      };
    }
    return { accepted: true, orderHash: res.orderHash, status: res.status };
  }
  if (res.status === 409 || res.code === "ORDER_ALREADY_REJECTED") {
    return { accepted: false, retryable: false, message: `Lệnh này đã bị từ chối trước đó — ${REJECTED_RETENTION}` };
  }
  if (res.code === PROTOCOL_ERROR) {
    return { accepted: false, retryable: true, message: `${res.message} Không thể khẳng định lệnh đã được nhận; xem Lịch sử lệnh.` };
  }
  if (res.status >= 500) {
    // A 5xx can happen AFTER the order was stored (reconcile still relays it), so "chưa được nhận" would be a lie.
    return {
      accepted: false, retryable: true,
      message: `Backend lỗi ${res.status} · ${res.code}. Chưa rõ lệnh đã được lưu hay chưa — gửi lại cùng chữ ký là idempotent, hoặc xem Lịch sử lệnh.`,
    };
  }
  return { accepted: false, retryable: true, message: `Backend từ chối (${res.status} · ${res.code}). Lệnh chưa được nhận.` };
}

/** UI state of the replay probe (the SAME signed order sent a second time). */
export type ReplayState = "idle" | "pending" | "same" | "other" | "refused" | "error";

/**
 * What the replay probe may claim about a re-sent order.
 *
 * `same` is the only good answer: the backend keyed the order by its hash and produced no second order.
 * `other` means the hash changed (the backend did not key by the signed order); `refused` means the
 * backend terminally refused the duplicate (the order had already been rejected); `error` is anything
 * retryable (transport, 5xx, malformed body) and says nothing about idempotency.
 */
export function replayVerdict(res: SubmitResult, expectedHash: string): { state: Exclude<ReplayState, "idle" | "pending">; note: string } {
  const out = submissionOutcome(res);
  if (out.accepted) {
    return out.orderHash.toLowerCase() === expectedHash.toLowerCase()
      ? { state: "same", note: "Backend trả về đúng order hash cũ — idempotent, không có lệnh thứ hai nào được sinh." }
      : { state: "other", note: `Backend trả order hash khác (${out.orderHash}) — không đúng hợp đồng idempotent.` };
  }
  return { state: out.retryable ? "error" : "refused", note: out.message };
}
