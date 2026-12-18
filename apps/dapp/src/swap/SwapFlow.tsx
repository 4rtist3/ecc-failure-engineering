import { useEffect, useMemo, useRef, useState } from "react";
import { usePublicClient, useReadContract, useSignTypedData } from "wagmi";
import type { Hex } from "viem";
import { BACKEND_URL } from "../chain.js";
import { erc20Abi, routerAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import { createQuoter } from "../lib/quote.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { buildDomain, buildOrder, deadlineLabel, ORDER_TYPES, resolveRecipient, toPayload, type SwapOrder } from "../lib/order.js";
import { encryptOrder } from "../lib/envelope.js";
import { fetchReceiverKey, submissionOutcome, submitOrder } from "../lib/submit.js";
import { shortError } from "../lib/tx.js";
import { useTx } from "../lib/useTx.js";
import { POLL } from "../lib/wagmiQuery.js";
import { SwapForm, type ReviewRequest } from "./form/SwapForm.js";
import { ReviewPanel, type ApproveState, type SignState } from "./review/ReviewPanel.js";
import { SubmitPanel, type SubmitPhase } from "./submit/SubmitPanel.js";
import { HistoryPanel } from "../history/HistoryPanel.js";
import { useOrderPoll } from "../history/useOrderPoll.js";
import { Card, Stepper, type StepState } from "../ui.js";

export interface SwapFlowProps {
  owner: Hex;
  config: AppConfig;
  /** Called once the backend has accepted an order (202) — the owner list refetches. */
  onAccepted?: (orderHash: string) => void;
  /** Called when a quote comes back from the backend (demo progress). */
  onQuoted?: () => void;
  /** Called once the relayer's transaction is confirmed (demo progress). */
  onConfirmed?: () => void;
}

/** Wires the swap panels (form → review → submit → history) to lib/* and wagmi. */
export function SwapFlow({ owner, config, onAccepted, onQuoted, onConfirmed }: SwapFlowProps) {
  const { chainId, router, tokenA, tokenB } = config;
  const tokens: [TokenInfo, TokenInfo] = [tokenA, tokenB];
  const client = usePublicClient();
  const { run, deadline } = useTx();
  const { signTypedDataAsync } = useSignTypedData();
  const quoter = useMemo(
    () =>
      createQuoter(async (p: { amountIn: bigint; tokenIn: string }) => {
        const r = await fetch(`${BACKEND_URL}/quote?tokenIn=${p.tokenIn}&amountIn=${p.amountIn}`);
        if (!r.ok) throw new Error(`/quote HTTP ${r.status}`);
        const q = (await r.json()) as { amountOut: string; blockNumber: string };
        onQuoted?.();
        return q;
      }),
    [onQuoted],
  );
  const [review, setReview] = useState<ReviewRequest | null>(null);
  const [recipientInput, setRecipientInput] = useState("");
  const [allowance, setAllowance] = useState<bigint | null>(null);
  const [approveState, setApproveState] = useState<ApproveState>("idle");
  const [approveHash, setApproveHash] = useState<Hex | null>(null);
  const [signState, setSignState] = useState<SignState>("idle");
  const [reviewError, setReviewError] = useState<string | null>(null);
  const [phase, setPhase] = useState<SubmitPhase>("idle");
  const [orderHash, setOrderHash] = useState<string | undefined>();
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [retryable, setRetryable] = useState(true);
  const signed = useRef<{ order: SwapOrder; signature: Hex } | null>(null);
  const poll = useOrderPoll(orderHash, BACKEND_URL);
  const confirmedNow = poll.status === "confirmed";
  useEffect(() => { if (confirmedNow) onConfirmed?.(); }, [confirmedNow, onConfirmed]);

  const balIn = useReadContract({
    address: review ? review.tokenIn.address : tokenA.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL,
  });

  // Read the real on-chain allowance (owner → router) for the token being spent, so the review
  // step offers an Approve only when it is actually needed (matches the relayer's pull semantics).
  useEffect(() => {
    if (!review || !client) { setAllowance(null); return; }
    let live = true;
    setApproveState("idle");
    setApproveHash(null);
    setReviewError(null);
    client
      .readContract({ address: review.tokenIn.address, abi: erc20Abi, functionName: "allowance", args: [owner, router] })
      .then((a) => { if (live) setAllowance(a as bigint); })
      .catch(() => { if (live) setAllowance(0n); });
    return () => { live = false; };
  }, [review, client, owner, router]);

  async function onApprove() {
    if (!review) return;
    setApproveState("pending");
    setReviewError(null);
    const r = await run({ address: review.tokenIn.address, abi: erc20Abi, functionName: "approve", args: [router, review.amountIn] });
    if (r.ok) { setAllowance(review.amountIn); setApproveState("done"); setApproveHash(r.hash); }
    else { setApproveState("idle"); setReviewError(r.message); }
  }

  /** Sends the already-signed order. Safe to retry while the backend has not decided; a terminal
   *  refusal (rejected / 409) is NOT retryable — the same signed order can never run again. */
  async function submitSigned() {
    const s = signed.current;
    if (!s) return;
    setSubmitError(null);
    setRetryable(true);
    setPhase("encrypting");
    try {
      const rk = await fetchReceiverKey(BACKEND_URL);
      const jwe = await encryptOrder(toPayload(s.order, s.signature), rk.jwk, rk.kid);
      setPhase("submitting");
      const out = submissionOutcome(await submitOrder(BACKEND_URL, jwe));
      if (out.accepted) { setOrderHash(out.orderHash); setPhase("submitted"); onAccepted?.(out.orderHash); }
      else { setSubmitError(out.message); setRetryable(out.retryable); setPhase("error"); }
    } catch (e) {
      setSubmitError(`Không gửi được lệnh: ${shortError(e)}`);
      setRetryable(true);
      setPhase("error");
    }
  }

  async function onSign() {
    const rc = resolveRecipient(recipientInput, owner);
    if (!rc.ok) { setReviewError(rc.error); return; }
    if (review && review.minOut <= 0n) {
      setSignState("idle");
      setReviewError("minAmountOut làm tròn về 0 — từ chối ký; tăng slippage hoặc lượng vào để có mức nhận tối thiểu > 0.");
      return;
    }
    setSignState("pending");
    setReviewError(null);
    try {
      if (!review || !client) throw new Error("thiếu RPC hoặc dữ liệu lệnh");
      const nonce = await client.readContract({ address: router, abi: routerAbi, functionName: "nonces", args: [owner] });
      const dl = await deadline();
      const order = buildOrder({
        owner, tokenIn: review.tokenIn.address, tokenOut: review.tokenOut.address,
        amountIn: review.amountIn.toString(), minAmountOut: review.minOut.toString(),
        recipient: rc.recipient, nonce: nonce.toString(), deadline: dl.toString(),
      });
      const domain = buildDomain(chainId, router);
      const signature = (await signTypedDataAsync({ domain, types: ORDER_TYPES, primaryType: "SwapOrder", message: order })) as Hex;
      signed.current = { order, signature };
      setSignState("signed");
      void submitSigned();
    } catch (e) {
      // Failed before anything was sent: user rejection in the wallet, or a wrong network.
      setSignState("rejected");
      setReviewError(shortError(e));
    }
  }

  function cancelReview() {
    setReview(null);
    setSignState("idle");
    setReviewError(null);
    setPhase("idle");
    setSubmitError(null);
    setRetryable(true);
    signed.current = null;
  }

  const rc = resolveRecipient(recipientInput, owner);
  const inLabel = review ? `${formatUnits(review.amountIn, review.tokenIn.decimals)} ${review.tokenIn.symbol}` : "";
  const outLabel = review ? `${formatUnits(review.minOut, review.tokenOut.decimals)} ${review.tokenOut.symbol}` : "";
  const needApprove = allowance !== null && review !== null && allowance < review.amountIn && approveState !== "done";
  const progress: StepState[] = [
    // approve: done when the tx exists or the allowance already covers it; active while it is being asked for
    approveHash !== null || signState === "signed" || orderHash ? "done" : needApprove ? "active" : review ? "done" : "todo",
    signState === "signed" ? "done" : signState === "rejected" ? "error" : orderHash ? "done" : review && !needApprove ? "active" : "todo",
    orderHash ? "done" : phase === "error" ? "error" : signState === "signed" ? "active" : "todo",
    poll.status === "confirmed" ? "done" : orderHash ? "active" : "todo",
  ];
  const steps = {
    approve: approveHash ?? (allowance !== null && review && allowance >= review.amountIn ? "đủ allowance" : "—"),
    sign: signState === "signed" ? "đã ký EIP-712" : signState === "rejected" ? "đã hủy" : "—",
    submit: orderHash ? "backend đã nhận (202)" : "—",
    receipt: poll.txHash ?? (poll.status === "confirmed" ? "đã confirm" : "—"),
  };

  return (
    <div className="stack">
      <Card label="swap" title="Swap" description="Quote theo block hiện tại; approve đúng lượng; ký EIP-712; backend mã hóa và chuyển tiếp lệnh.">
        <Stepper steps={[
          { label: "Approve", state: progress[0] },
          { label: "Ký EIP-712", state: progress[1] },
          { label: "Gửi backend", state: progress[2] },
          { label: "Xác nhận", state: progress[3] },
        ]} />
        <SwapForm tokens={tokens} balanceIn={typeof balIn.data === "bigint" ? balIn.data : null} disabled={!!review}
                  onQuote={quoter.request} onReview={setReview} />
        {review && (
          <label className="field">
            <span>Người nhận (để trống = chính bạn)</span>
            <input className="input mono" aria-label="recipient" value={recipientInput} placeholder={owner}
                   onChange={(e) => setRecipientInput(e.target.value)} />
          </label>
        )}
      </Card>
      {review && (
        <ReviewPanel
          order={{
            recipient: rc.ok ? rc.recipient : recipientInput, minOut: outLabel,
            deadline: signed.current ? deadlineLabel(signed.current.order.deadline) : "+10 phút kể từ khi ký",
            amountIn: review.amountIn,
          }}
          allowance={allowance} approveState={approveState} signState={signState} amountInLabel={inLabel}
          error={rc.ok ? reviewError : rc.error}
          onApprove={() => void onApprove()} onSign={() => void onSign()} onReject={cancelReview}
        />
      )}
      {phase !== "idle" && <SubmitPanel phase={phase} orderHash={orderHash} error={submitError} retryable={retryable} onRetry={() => void submitSigned()} />}
      {orderHash && (
        <HistoryPanel orderHash={orderHash} status={poll.status} txHash={poll.txHash} offline={poll.offline} reason={poll.reason}
                      steps={steps} onRefresh={() => void poll.refresh()} />
      )}
    </div>
  );
}
