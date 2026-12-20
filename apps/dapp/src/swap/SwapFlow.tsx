import { useCallback, useEffect, useMemo } from "react";
import { useConfig, usePublicClient, useReadContract, useSignTypedData } from "wagmi";
import { getAccount } from "wagmi/actions";
import type { Hex } from "viem";
import { BACKEND_URL, labChain } from "../chain.js";
import { erc20Abi, routerAbi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import { createQuoter } from "../lib/quote.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { buildDomain, buildOrder, deadlineLabel, ORDER_TYPES, orderDigest, resolveRecipient, toPayload } from "../lib/order.js";
import { encryptOrder } from "../lib/envelope.js";
import { fetchReceiverKey, replayVerdict, submissionOutcome, submitOrder } from "../lib/submit.js";
import { shortError } from "../lib/tx.js";
import { useTx } from "../lib/useTx.js";
import { POLL } from "../lib/wagmiQuery.js";
import { SwapForm } from "./form/SwapForm.js";
import { ReviewPanel } from "./review/ReviewPanel.js";
import { SubmitPanel } from "./submit/SubmitPanel.js";
import { HistoryPanel } from "../history/HistoryPanel.js";
import type { OrderPoll } from "../history/useOrderPoll.js";
import { Card, Stepper, type StepState } from "../ui.js";
import { isCurrent, patchSession, readSession, resetSession, useSwapSession, type SwapSession } from "./session.js";

export interface SwapFlowProps {
  owner: Hex;
  config: AppConfig;
  /** owner+chain+router key of the in-memory session (see session.ts): the state survives every view change. */
  sessionKey: string;
  /** The poller lives in App, so it keeps running while the user visits another view (M05). */
  poll: OrderPoll;
  /** Called once the backend has accepted an order (202) — the owner list refetches. */
  onAccepted?: (orderHash: string) => void;
  /** Called when a quote comes back from the backend (demo progress). */
  onQuoted?: () => void;
  /** Called when a replay probe (the same signed order sent again) came back with the same orderHash. */
  onReplayed?: () => void;
}

/** A hung request must not park the panel in "encrypting"/"submitting" for ever: the retry button only exists in
 *  the error phase, so a silent hang would leave the user with no way out (14B-59). */
const SUBMIT_TIMEOUT_MS = 30_000;

function deadlineSignal(ms: number): { signal: AbortSignal; done: () => void } {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  return { signal: ctrl.signal, done: () => clearTimeout(timer) };
}

/** DOMException is not an Error in every runtime — read the name instead of using instanceof. */
const isAbort = (e: unknown): boolean =>
  typeof e === "object" && e !== null && ["AbortError", "TimeoutError"].includes(String((e as { name?: unknown }).name));

const failure = (e: unknown): string =>
  isAbort(e)
    ? `quá ${SUBMIT_TIMEOUT_MS / 1000} giây không có phản hồi — không rõ backend đã nhận lệnh hay chưa; gửi lại cùng chữ ký là idempotent.`
    : shortError(e);

/** Wires the swap panels (form → review → submit → history) to lib/* and wagmi.
 *
 * Every async operation is bound to `{sessionKey, generation}` and re-checked before it stores a signature, POSTs
 * or writes state, so a cancel ("Hủy"/"Lệnh mới") or a wallet/chain change cannot be overtaken by a late callback. */
export function SwapFlow({ owner, config, sessionKey: key, poll, onAccepted, onQuoted, onReplayed }: SwapFlowProps) {
  const { chainId, router, tokenA, tokenB } = config;
  const tokens: [TokenInfo, TokenInfo] = [tokenA, tokenB];
  const client = usePublicClient();
  const wagmi = useConfig();
  const { run, deadline } = useTx();
  const { signTypedDataAsync } = useSignTypedData();
  const s = useSwapSession(key);
  const patch = useCallback((p: Partial<SwapSession>) => patchSession(key, p), [key]);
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

  // N03: both balances are read and handed over keyed by address, so a flipped pair reads the token it spends.
  const balA = useReadContract({ address: tokenA.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  const balB = useReadContract({ address: tokenB.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  const balances = useMemo(
    () => ({
      [tokenA.address.toLowerCase()]: typeof balA.data === "bigint" ? balA.data : null,
      [tokenB.address.toLowerCase()]: typeof balB.data === "bigint" ? balB.data : null,
    }),
    [balA.data, balB.data, tokenA.address, tokenB.address],
  );

  const review = s.review;

  // Read the real on-chain allowance (owner → router) for the token being spent, so the review
  // step offers an Approve only when it is actually needed (matches the relayer's pull semantics).
  useEffect(() => {
    if (!review || !client) { patch({ allowance: null }); return; }
    let live = true;
    patch({ approveState: "idle", approveHash: null, reviewError: null, allowance: null });
    client
      .readContract({ address: review.tokenIn.address, abi: erc20Abi, functionName: "allowance", args: [owner, router] })
      .then((a) => { if (live) patch({ allowance: a as bigint }); })
      .catch(() => { if (live) patch({ allowance: 0n }); });
    return () => { live = false; };
  }, [review, client, owner, router, patch]);

  /** M06/M07: the wallet must still be the one this session belongs to, on the chain the config serves. */
  const walletProblem = useCallback((): string | null => {
    const a = getAccount(wagmi);
    if (!a.isConnected || !a.address) return "Ví đã ngắt kết nối — không gửi lệnh.";
    if (a.address.toLowerCase() !== owner.toLowerCase()) return "Ví đã đổi sang địa chỉ khác — không gửi lệnh của phiên cũ.";
    if (a.chainId !== labChain.id || a.chainId !== chainId) return `Ví đang ở chain ${a.chainId}; lệnh này được ký cho chain ${chainId}.`;
    return null;
  }, [wagmi, owner, chainId]);

  async function onApprove() {
    const { review: rv, generation } = readSession(key);
    if (!rv) return;
    patch({ approveState: "pending", reviewError: null });
    const r = await run({ address: rv.tokenIn.address, abi: erc20Abi, functionName: "approve", args: [router, rv.amountIn] });
    if (!isCurrent(key, generation)) return; // cancelled or another session meanwhile
    if (!r.ok) { patch({ approveState: "idle", reviewError: r.message }); return; }
    patch({ approveState: "done", approveHash: r.hash });
    // M08: never assume the allowance — read it back from the chain.
    if (!client) return;
    try {
      const a = await client.readContract({ address: rv.tokenIn.address, abi: erc20Abi, functionName: "allowance", args: [owner, router] });
      if (isCurrent(key, generation)) patch({ allowance: a as bigint });
    } catch {
      /* keep "done": the review re-reads the allowance whenever it opens again */
    }
  }

  /** Sends the already-signed order. Safe to retry while the backend has not decided; a terminal
   *  refusal (rejected / 409) is NOT retryable — the same signed order cannot run again while the backend
   *  still holds the record. */
  async function submitSigned() {
    const { signed: sg, generation, phase } = readSession(key);
    if (!sg || phase === "encrypting" || phase === "submitting") return;
    patch({ submitError: null, retryable: true, phase: "encrypting" });
    const t = deadlineSignal(SUBMIT_TIMEOUT_MS);
    try {
      const rk = await fetchReceiverKey(BACKEND_URL, t.signal);
      const jwe = await encryptOrder(toPayload(sg.order, sg.signature), rk.jwk, rk.kid);
      if (!isCurrent(key, generation)) return;
      const problem = walletProblem();
      if (problem) { patch({ phase: "error", submitError: problem, retryable: true }); return; }
      patch({ phase: "submitting" });
      // N01: the backend must answer with the digest of the order we signed, not with some other hash.
      const out = submissionOutcome(await submitOrder(BACKEND_URL, jwe, t.signal), sg.digest);
      if (!isCurrent(key, generation)) return;
      if (out.accepted) {
        patch({ orderHash: out.orderHash, backendStatus: out.status, phase: "submitted" });
        onAccepted?.(out.orderHash);
      } else {
        patch({ submitError: out.message, retryable: out.retryable, phase: "error" });
      }
    } catch (e) {
      if (!isCurrent(key, generation)) return;
      patch({ submitError: `Không gửi được lệnh: ${failure(e)}`, retryable: true, phase: "error" });
    } finally {
      t.done();
    }
  }

  /** Replay probe: encrypt and send the SAME signed order again. The backend keys orders by orderHash, so a
   *  correct backend answers with the same hash and never produces a second swap; a different hash would mean
   *  the backend did not key by the signed order. Nothing here can move funds twice. */
  async function replaySigned() {
    const { signed: sg, generation, orderHash: hash } = readSession(key);
    if (!sg || !hash) return;
    patch({ replay: { state: "pending", note: null } });
    const t = deadlineSignal(SUBMIT_TIMEOUT_MS);
    try {
      const rk = await fetchReceiverKey(BACKEND_URL, t.signal);
      const jwe = await encryptOrder(toPayload(sg.order, sg.signature), rk.jwk, rk.kid);
      if (!isCurrent(key, generation)) return;
      const problem = walletProblem(); // M06/M07: the replay belongs to this wallet's session, like every other POST
      if (problem) { patch({ replay: { state: "error", note: problem } }); return; }
      const v = replayVerdict(await submitOrder(BACKEND_URL, jwe, t.signal), sg.digest);
      if (!isCurrent(key, generation)) return;
      patch({ replay: v });
      if (v.state === "same") onReplayed?.();
    } catch (e) {
      if (!isCurrent(key, generation)) return;
      patch({ replay: { state: "error", note: `Không gửi lại được lệnh: ${failure(e)}` } });
    } finally {
      t.done();
    }
  }

  async function onSign() {
    const { review: rv, generation, recipientInput: input } = readSession(key);
    const rc = resolveRecipient(input, owner);
    if (!rc.ok) { patch({ reviewError: rc.error }); return; }
    if (!rv) return;
    if (rv.minOut <= 0n) {
      patch({
        signState: "idle",
        reviewError: "minAmountOut làm tròn về 0 — từ chối ký; tăng slippage hoặc lượng vào để có mức nhận tối thiểu > 0.",
      });
      return;
    }
    const problem = walletProblem();
    if (problem) { patch({ signState: "rejected", reviewError: problem }); return; }
    patch({ signState: "pending", reviewError: null });
    try {
      if (!client) throw new Error("thiếu RPC hoặc dữ liệu lệnh");
      const nonce = await client.readContract({ address: router, abi: routerAbi, functionName: "nonces", args: [owner] });
      const dl = await deadline();
      const order = buildOrder({
        owner, tokenIn: rv.tokenIn.address, tokenOut: rv.tokenOut.address,
        amountIn: rv.amountIn.toString(), minAmountOut: rv.minOut.toString(),
        recipient: rc.recipient, nonce: nonce.toString(), deadline: dl.toString(),
      });
      const domain = buildDomain(chainId, router);
      const late = walletProblem(); // the chain or the account may have changed while we were reading
      if (late) throw new Error(late);
      const signature = (await signTypedDataAsync({ domain, types: ORDER_TYPES, primaryType: "SwapOrder", message: order })) as Hex;
      // M06: a cancel or a wallet change while the wallet was open must not let this signature through.
      if (!isCurrent(key, generation)) return;
      const after = walletProblem();
      if (after) { patch({ signState: "rejected", reviewError: after }); return; }
      patch({
        signed: { order, signature, digest: orderDigest(domain, order) },
        canReplay: true, replay: { state: "idle", note: null }, signState: "signed",
      });
      void submitSigned();
    } catch (e) {
      if (!isCurrent(key, generation)) return;
      // Failed before anything was sent: user rejection in the wallet, or a wrong network.
      patch({ signState: "rejected", reviewError: shortError(e) });
    }
  }

  /** "Hủy" / "Lệnh mới": clears the session AND bumps its generation, so nothing in flight can write back. */
  function cancelReview() {
    resetSession(key);
  }

  const rc = resolveRecipient(s.recipientInput, owner);
  const snap = s.signed?.order ?? null;
  const tokenOf = (addr: string): TokenInfo | null => tokens.find((t) => t.address.toLowerCase() === addr.toLowerCase()) ?? null;
  const snapIn = snap ? tokenOf(snap.tokenIn) : null;
  const snapOut = snap ? tokenOf(snap.tokenOut) : null;
  // N04: after signing, every visible value comes from the signed snapshot, never from live inputs.
  const inLabel = snap && snapIn
    ? `${formatUnits(snap.amountIn, snapIn.decimals)} ${snapIn.symbol}`
    : review ? `${formatUnits(review.amountIn, review.tokenIn.decimals)} ${review.tokenIn.symbol}` : "";
  const outLabel = snap && snapOut
    ? `${formatUnits(snap.minAmountOut, snapOut.decimals)} ${snapOut.symbol}`
    : review ? `${formatUnits(review.minOut, review.tokenOut.decimals)} ${review.tokenOut.symbol}` : "";
  const needApprove = s.allowance !== null && review !== null && s.allowance < review.amountIn && s.approveState !== "done";
  const progress: StepState[] = [
    // approve: done when the tx exists or the allowance already covers it; active while it is being asked for
    s.approveHash !== null || s.signState === "signed" || s.orderHash ? "done" : needApprove ? "active" : review ? "done" : "todo",
    s.signState === "signed" ? "done" : s.signState === "rejected" ? "error" : s.orderHash ? "done" : review && !needApprove ? "active" : "todo",
    s.orderHash ? "done" : s.phase === "error" ? "error" : s.signState === "signed" ? "active" : "todo",
    // The receipt step belongs to the order of THIS session: without an order hash the poller has nothing to
    // report, whatever status it may still hold from the previous one.
    s.orderHash && poll.status === "confirmed" ? "done" : s.orderHash ? "active" : "todo",
  ];
  const steps = {
    approve: s.approveHash ?? (s.allowance !== null && review && s.allowance >= review.amountIn ? "đủ allowance" : "—"),
    sign: s.signState === "signed" ? "đã ký EIP-712" : s.signState === "rejected" ? "đã hủy" : "—",
    submit: s.orderHash ? "backend đã nhận (202)" : "—",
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
        {/* Locked while a review is open: nothing here may change a quote that is about to be signed. The draft is
            restored from the session's review, so a remount never shows an empty form next to a filled review panel.
            `key` follows the session generation: "Hủy" / "Lệnh mới" reset the session and must start from an EMPTY
            form — the cancelled draft (and its stale quote) may not survive the cancel. */}
        <SwapForm key={s.generation} tokens={tokens} balances={balances} disabled={!!review} initial={review}
                  onQuote={quoter.request} onReview={(r) => patch({ review: r })} />
        {review && (
          <label className="field">
            <span>Người nhận (để trống = chính bạn)</span>
            <input className="input mono" aria-label="recipient" value={s.recipientInput} placeholder={owner}
                   disabled={s.signState === "signed"} onChange={(e) => patch({ recipientInput: e.target.value })} />
          </label>
        )}
      </Card>
      {review && (
        <ReviewPanel
          order={{
            recipient: snap ? snap.recipient : rc.ok ? rc.recipient : s.recipientInput,
            minOut: outLabel,
            deadline: snap ? deadlineLabel(snap.deadline) : "+10 phút kể từ khi ký",
            amountIn: snap ? snap.amountIn : review.amountIn,
          }}
          allowance={s.allowance} approveState={s.approveState} signState={s.signState}
          amountInLabel={inLabel} minOutLabel={outLabel}
          error={rc.ok ? s.reviewError : rc.error}
          onApprove={() => void onApprove()} onSign={() => void onSign()} onReject={cancelReview} onNewOrder={cancelReview}
        />
      )}
      {s.phase !== "idle" && (
        <SubmitPanel phase={s.phase} orderHash={s.orderHash} backendStatus={s.backendStatus} error={s.submitError} retryable={s.retryable}
                     onRetry={() => void submitSigned()}
                     onReplay={s.canReplay && s.orderHash ? () => void replaySigned() : undefined} replay={s.replay} />
      )}
      {s.orderHash && (
        <HistoryPanel orderHash={s.orderHash} status={poll.status} txHash={poll.txHash} offline={poll.offline} stalled={poll.stalled} reason={poll.reason}
                      steps={steps} onRefresh={() => void poll.refresh()} />
      )}
    </div>
  );
}
