/** Backend order submission + receiver-key fetch. Idempotent: same order → same orderHash. */
import type { JWK } from "jose";

export interface ReceiverKey { kid: string; jwk: JWK; validUntil: string; }
export type SubmitResult = { ok: true; orderHash: string; status: string } | { ok: false; code: string; status: number };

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
  return { ok: false, code: String(body.code ?? "ERROR"), status: res.status };
}
