/** EIP-712 SwapOrder (mirrors backend orderTypes/orderDomain) + submit payload shape. */
import { hashTypedData, type Hex } from "viem";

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
