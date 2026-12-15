import { validate as validateSchema } from "@ecclab/schemas";
import { recoverWithPolicy } from "@ecclab/crypto-vectors/policy";
import { getAddress, hashTypedData, type Hex } from "viem";
import type { AppConfig } from "../config.js";

export const orderTypes = {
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

export const orderDomain = (cfg: AppConfig) =>
  ({ name: "ECCLabSwapRouter", version: "1", chainId: cfg.chainId, verifyingContract: cfg.router }) as const;

export interface SignedOrder {
  owner: Hex; tokenIn: Hex; tokenOut: Hex; amountIn: bigint; minAmountOut: bigint;
  recipient: Hex; nonce: bigint; deadline: bigint;
}

export type ValidationResult =
  | { ok: true; order: SignedOrder; signature: Hex; orderHash: Hex; owner: Hex }
  | { ok: false; code: "INVALID_REQUEST" | "ORDER_REJECTED"; reason: string };

/** Schema (incl. uint256 range) → pair → EIP-712 digest → signer recovery under the deployed
 * verifier policy (SEC-V01) == owner. */
export async function validatePayload(payload: unknown, cfg: AppConfig): Promise<ValidationResult> {
  const errors = validateSchema("order-payload", payload);
  if (!errors.ok) return { ok: false, code: "INVALID_REQUEST", reason: "schema" };
  const p = payload as { order: Record<string, string>; signature: Hex };
  const o = p.order;
  const order: SignedOrder = {
    owner: getAddress(o.owner),
    tokenIn: getAddress(o.tokenIn),
    tokenOut: getAddress(o.tokenOut),
    amountIn: BigInt(o.amountIn),
    minAmountOut: BigInt(o.minAmountOut),
    recipient: getAddress(o.recipient),
    nonce: BigInt(o.nonce),
    deadline: BigInt(o.deadline),
  };
  const a = cfg.tokenA.address.toLowerCase();
  const b = cfg.tokenB.address.toLowerCase();
  const tin = order.tokenIn.toLowerCase();
  const tout = order.tokenOut.toLowerCase();
  if (!((tin === a && tout === b) || (tin === b && tout === a))) return { ok: false, code: "ORDER_REJECTED", reason: "pair" };
  if (order.amountIn === 0n || order.minAmountOut === 0n) return { ok: false, code: "ORDER_REJECTED", reason: "zero_amount" };
  if (/^0x0{40}$/i.test(order.recipient)) return { ok: false, code: "ORDER_REJECTED", reason: "zero_recipient" };
  const orderHash = hashTypedData({ domain: orderDomain(cfg), types: orderTypes, primaryType: "SwapOrder", message: order });
  let signer: string;
  try {
    // SEC-V01 follows the deployed profile: standard/fixed enforce low-s + range (= recoverStrict);
    // G_weak_policy drops enforce_low_s so a malleable high-s twin passes the backend verifier.
    signer = await recoverWithPolicy(orderHash, p.signature, cfg.faults.verifier);
  } catch {
    return { ok: false, code: "ORDER_REJECTED", reason: "signature_policy" };
  }
  if (signer.toLowerCase() !== order.owner.toLowerCase()) return { ok: false, code: "ORDER_REJECTED", reason: "signer_mismatch" };
  return { ok: true, order, signature: p.signature, orderHash, owner: order.owner };
}
