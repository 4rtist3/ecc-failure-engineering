import { useEffect, useMemo, useState } from "react";
import { usePublicClient, useSignTypedData, useWriteContract } from "wagmi";
import type { Hex } from "viem";
import { BACKEND_URL } from "../chain.js";
import { erc20Abi, routerAbi } from "../abis.js";
import { createQuoter } from "../lib/quote.js";
import { buildDomain, buildOrder, ORDER_TYPES, toPayload } from "../lib/order.js";
import { encryptOrder } from "../lib/envelope.js";
import { fetchReceiverKey, submitOrder } from "../lib/submit.js";
import { SwapForm, type TokenInfo } from "./form/SwapForm.js";
import { ReviewPanel, type ApproveState, type SignState } from "./review/ReviewPanel.js";
import { SubmitPanel, type SubmitPhase } from "./submit/SubmitPanel.js";
import { HistoryPanel } from "../history/HistoryPanel.js";

export interface SwapFlowProps {
  owner: Hex;
  chainId: number;
  router: Hex;
  tokens: [TokenInfo, TokenInfo];
}

/** Wires the swap panels (form → review → submit → history) to lib/* and wagmi. */
export function SwapFlow({ owner, chainId, router, tokens }: SwapFlowProps) {
  const client = usePublicClient();
  const { writeContractAsync } = useWriteContract();
  const { signTypedDataAsync } = useSignTypedData();
  const quoter = useMemo(
    () => createQuoter(async (p: { amountIn: bigint; tokenIn: string }) => {
      const r = await fetch(`${BACKEND_URL}/quote?tokenIn=${p.tokenIn}&amountIn=${p.amountIn}`);
      return (await r.json()) as { amountOut: string; blockNumber: string };
    }),
    [],
  );
  const [review, setReview] = useState<{ amountIn: bigint; minOut: bigint; tokenIn: TokenInfo; tokenOut: TokenInfo } | null>(null);
  const [allowance, setAllowance] = useState<bigint>(0n);
  const [approveState, setApproveState] = useState<ApproveState>("idle");
  const [signState, setSignState] = useState<SignState>("idle");
  const [phase, setPhase] = useState<SubmitPhase>("idle");
  const [orderHash, setOrderHash] = useState<string | undefined>();
  const [status, setStatus] = useState<string>("received");

  // Read the real on-chain allowance (owner → router) for the token being spent, so the review
  // step offers an Approve only when it is actually needed (matches the relayer's pull semantics).
  useEffect(() => {
    if (!review || !client) return;
    setApproveState("idle");
    let live = true;
    client
      .readContract({ address: review.tokenIn.address as Hex, abi: erc20Abi, functionName: "allowance", args: [owner, router] })
      .then((a) => { if (live) setAllowance(a as bigint); })
      .catch(() => { if (live) setAllowance(0n); });
    return () => { live = false; };
  }, [review, client, owner, router]);

  async function onApprove() {
    if (!review || !client) return;
    setApproveState("pending");
    try {
      const hash = await writeContractAsync({ address: review.tokenIn.address as Hex, abi: erc20Abi, functionName: "approve", args: [router, review.amountIn] });
      await client.waitForTransactionReceipt({ hash });
      setAllowance(review.amountIn);
      setApproveState("done");
    } catch {
      setApproveState("idle");
    }
  }

  async function onSign() {
    if (!review || !client) return;
    setSignState("pending");
    try {
      const nonce = await client.readContract({ address: router, abi: routerAbi, functionName: "nonces", args: [owner] });
      const block = await client.getBlock();
      const order = buildOrder({
        owner, tokenIn: review.tokenIn.address, tokenOut: review.tokenOut.address,
        amountIn: review.amountIn.toString(), minAmountOut: (review.minOut > 0n ? review.minOut : 1n).toString(),
        recipient: owner, nonce: nonce.toString(), deadline: (block.timestamp + 600n).toString(),
      });
      const domain = buildDomain(chainId, router);
      const signature = (await signTypedDataAsync({ domain, types: ORDER_TYPES, primaryType: "SwapOrder", message: order })) as Hex;
      setSignState("signed");
      setPhase("encrypting");
      const rk = await fetchReceiverKey(BACKEND_URL);
      const jwe = await encryptOrder(toPayload(order, signature), rk.jwk, rk.kid);
      setPhase("submitting");
      const res = await submitOrder(BACKEND_URL, jwe);
      if (res.ok) { setOrderHash(res.orderHash); setPhase("submitted"); }
    } catch {
      setSignState("rejected");
    }
  }

  async function refresh(hash: string) {
    const o = await (await fetch(`${BACKEND_URL}/orders/${hash}`)).json();
    setStatus(o.status);
  }

  return (
    <div>
      <SwapForm tokens={tokens} onQuote={quoter.request} onReview={setReview} />
      {review && (
        <ReviewPanel
          order={{ recipient: owner, minOut: review.minOut.toString(), deadline: "+10m", amountIn: review.amountIn }}
          allowance={allowance} approveState={approveState} signState={signState}
          onApprove={onApprove}
          onSign={onSign} onReject={() => setSignState("rejected")}
        />
      )}
      {phase !== "idle" && <SubmitPanel phase={phase} orderHash={orderHash} />}
      {orderHash && <HistoryPanel orderHash={orderHash} status={status} onRefresh={refresh} />}
    </div>
  );
}
