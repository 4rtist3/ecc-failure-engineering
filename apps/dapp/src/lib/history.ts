/** Owner order list + single order view (backend GET /wallets/:address/orders, GET /orders/:hash). */
import { isAddress, isHash } from "viem";
import { tokenFor } from "../auth/useSession.js";

export interface OrderSummary {
  orderHash: string;
  status: string;
  amountIn: string | null;
  amountOut: string | null;
  txHash: string | null;
  reason: string | null;
  createdAt: string;
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

export function parseOrder(o: unknown): OrderSummary | null {
  const x = o as Record<string, unknown> | null;
  if (!x || typeof x.orderHash !== "string" || !isHash(x.orderHash) || typeof x.status !== "string") return null;
  return {
    orderHash: x.orderHash, status: x.status, amountIn: str(x.amountIn), amountOut: str(x.amountOut),
    txHash: str(x.txHash), reason: str(x.reason), createdAt: str(x.createdAt) ?? "",
  };
}

export async function fetchOrders(baseUrl: string, owner: string, limit = 20, signal?: AbortSignal): Promise<OrderSummary[]> {
  if (!isAddress(owner, { strict: false })) throw new Error("owner address is invalid");
  const token = tokenFor(owner);
  const headers: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(`${baseUrl}/wallets/${owner}/orders?limit=${limit}`, { signal, headers });
  if (res.status === 401 || res.status === 403) throw new Error("cần đăng nhập bằng ví để xem lịch sử lệnh");
  if (!res.ok) throw new Error(`/wallets/:address/orders trả HTTP ${res.status}`);
  const body = (await res.json()) as { items?: unknown };
  if (!Array.isArray(body.items)) throw new Error("định dạng danh sách lệnh không hợp lệ");
  return body.items.map(parseOrder).filter((o): o is OrderSummary => o !== null);
}

/** One order by hash. `signal` lets a caller that no longer wants the answer (the poll moved to another hash, the
 *  component unmounted) cancel the request instead of paying for a GET nobody reads (14B-50). */
export async function fetchOrder(baseUrl: string, hash: string, signal?: AbortSignal): Promise<OrderSummary> {
  if (!isHash(hash)) throw new Error("order hash is invalid");
  const url = `${baseUrl}/orders/${hash}`;
  const res = await (signal ? fetch(url, { signal }) : fetch(url));
  if (!res.ok) throw new Error(`/orders/:hash trả HTTP ${res.status}`);
  const o = parseOrder(await res.json());
  if (!o) throw new Error("định dạng lệnh không hợp lệ");
  return o;
}

export function shortHex(h: string, n = 6): string {
  return h.length > 2 * n + 2 ? `${h.slice(0, n + 2)}…${h.slice(-n)}` : h;
}
