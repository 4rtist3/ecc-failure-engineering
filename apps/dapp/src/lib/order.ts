/** EIP-712 SwapOrder (mirrors backend orderTypes/orderDomain) + submit payload shape. */
import { getAddress, hashTypedData, isAddress, type Hex } from "viem";

export const ORDER_TYPES = {
  SwapOrder: [
    { name: "owner", type: "address" },
    { name: "tokenIn", type: "address" },
    { name: "tokenOut", type: "address" },
    { name: "amountIn", type: "uint256" },
    { name: "minAmountOut", type: "uint256" },
    { name: "recipient", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
} as const;

export interface SwapOrder {
  owner: Hex; tokenIn: Hex; tokenOut: Hex; amountIn: bigint; minAmountOut: bigint;
  recipient: Hex; nonce: bigint; deadline: bigint;
}

export function buildDomain(chainId: number, verifyingContract: Hex) {
  return { name: "ECCLabSwapRouter", version: "1", chainId, verifyingContract } as const;
}

export function buildOrder(f: Record<string, string>): SwapOrder {
  return {
    owner: f.owner as Hex, tokenIn: f.tokenIn as Hex, tokenOut: f.tokenOut as Hex,
    amountIn: BigInt(f.amountIn), minAmountOut: BigInt(f.minAmountOut),
    recipient: f.recipient as Hex, nonce: BigInt(f.nonce), deadline: BigInt(f.deadline),
  };
}

export function orderDigest(domain: ReturnType<typeof buildDomain>, order: SwapOrder): Hex {
  return hashTypedData({ domain, types: ORDER_TYPES, primaryType: "SwapOrder", message: order });
}

export function toPayload(order: SwapOrder, signature: Hex) {
  return {
    schemaVersion: 1,
    order: {
      owner: order.owner, tokenIn: order.tokenIn, tokenOut: order.tokenOut,
      amountIn: order.amountIn.toString(), minAmountOut: order.minAmountOut.toString(),
      recipient: order.recipient, nonce: order.nonce.toString(), deadline: order.deadline.toString(),
    },
    signature,
  };
}

/** Recipient input: empty → the owner; a valid address → checksummed; anything else → error. */
export function resolveRecipient(input: string, owner: Hex): { ok: true; recipient: Hex } | { ok: false; error: string } {
  const v = input.trim();
  if (!v) return { ok: true, recipient: owner };
  if (!isAddress(v, { strict: false })) return { ok: false, error: "Địa chỉ người nhận không hợp lệ" };
  // 14B-61: isAddress(..., {strict:false}) accepts 0x000…0, but the backend rejects it unconditionally
  // (orders/validate.ts: `zero_recipient`), so signing one would burn a signature on an order that can never run.
  if (/^0x0{40}$/i.test(v)) return { ok: false, error: "Địa chỉ người nhận không được là 0x000…000 — backend luôn từ chối" };
  return { ok: true, recipient: getAddress(v) as Hex };
}

/** Human deadline in UTC (stable across the operator's time zone): "2026-12-07 11:20 UTC". */
export function deadlineLabel(deadline: bigint): string {
  const d = new Date(Number(deadline) * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}
