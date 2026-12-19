/** In-memory store for the in-flight swap session (NEVER localStorage: a signature must not outlive the tab).
 *
 * M05: the signed order, its hash and the submit state must survive navigating between views, so they live above
 * the view switch instead of inside `SwapFlow`. M06: every async operation is bound to
 * `{owner, chainId, router, generation}`; a cancel ("Hủy" / "Lệnh mới") or a wallet change resets the session and
 * bumps `generation`, and a late callback must re-check it before storing a signature, POSTing or touching state. */
import { useCallback, useSyncExternalStore } from "react";
import type { Hex } from "viem";
import type { SwapOrder } from "../lib/order.js";
import type { ReplayState } from "../lib/submit.js";
import type { ReviewRequest } from "./form/SwapForm.js";
import type { ApproveState, SignState } from "./review/ReviewPanel.js";
import type { SubmitPhase } from "./submit/SubmitPanel.js";

export interface SignedOrder {
  order: SwapOrder;
  signature: Hex;
  /** EIP-712 digest of `order` under the router domain — what the backend must answer with. */
  digest: Hex;
}

export interface SwapSession {
  /** Bumped by every reset: a callback that captured an older generation must not touch this session. */
  generation: number;
  review: ReviewRequest | null;
  recipientInput: string;
  /** null while the on-chain allowance is still being read. */
  allowance: bigint | null;
  approveState: ApproveState;
  approveHash: Hex | null;
  signState: SignState;
  reviewError: string | null;
  phase: SubmitPhase;
  orderHash: string | undefined;
  /** The status the backend reported for the accepted order (a re-sent order may already be terminal). */
  backendStatus: string | undefined;
  submitError: string | null;
  retryable: boolean;
  canReplay: boolean;
  replay: { state: ReplayState; note: string | null };
  signed: SignedOrder | null;
}

const EMPTY: SwapSession = {
  generation: 0,
  review: null,
  recipientInput: "",
  allowance: null,
  approveState: "idle",
  approveHash: null,
  signState: "idle",
  reviewError: null,
  phase: "idle",
  orderHash: undefined,
  backendStatus: undefined,
  submitError: null,
  retryable: true,
  canReplay: false,
  replay: { state: "idle", note: null },
  signed: null,
};

const sessions = new Map<string, SwapSession>();
const listeners = new Map<string, Set<() => void>>();

/** One session per (owner, chain, router): a different wallet or chain never sees another session's order. */
export function sessionKey(owner: Hex, chainId: number, router: Hex): string {
  return `${owner.toLowerCase()}:${chainId}:${router.toLowerCase()}`;
}

export function readSession(key: string): SwapSession {
  return sessions.get(key) ?? EMPTY;
}

function notify(key: string): void {
  for (const l of listeners.get(key) ?? []) l();
}

export function patchSession(key: string, patch: Partial<SwapSession>): void {
  sessions.set(key, { ...readSession(key), ...patch });
  notify(key);
}

/** Cancels the session: everything is cleared AND the generation moves, so in-flight work cannot write back. */
export function resetSession(key: string): void {
  sessions.set(key, { ...EMPTY, generation: readSession(key).generation + 1 });
  notify(key);
}

export function subscribeSession(key: string, listener: () => void): () => void {
  const set = listeners.get(key) ?? new Set<() => void>();
  set.add(listener);
  listeners.set(key, set);
  return () => {
    set.delete(listener);
    if (set.size === 0) listeners.delete(key);
  };
}

/** True while an operation started for `generation` may still write to `key`. */
export function isCurrent(key: string, generation: number): boolean {
  return readSession(key).generation === generation;
}

export function useSwapSession(key: string | null): SwapSession {
  const subscribe = useCallback((cb: () => void) => (key ? subscribeSession(key, cb) : () => {}), [key]);
  const snapshot = useCallback(() => (key ? readSession(key) : EMPTY), [key]);
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

/** Test helper: forget every session (the store is module state, so tests must not leak it into each other). */
export function clearAllSessions(): void {
  sessions.clear();
  listeners.clear();
}
