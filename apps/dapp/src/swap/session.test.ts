// @vitest-environment jsdom
import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  clearAllSessions, isCurrent, patchSession, readSession, resetSession, sessionKey, subscribeSession, useSwapSession,
} from "./session.js";

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const;
const ROUTER = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as const;
const KEY = sessionKey(OWNER, 31337, ROUTER);
const hex = (s: string) => s as `0x${string}`;

afterEach(() => clearAllSessions());

describe("swap session store (M05/M06)", () => {
  it("keys one session per owner + chain + router, case-insensitively", () => {
    expect(KEY).toBe(`${OWNER.toLowerCase()}:31337:${ROUTER.toLowerCase()}`);
    expect(sessionKey(hex(OWNER.toUpperCase().replace("0X", "0x")), 31337, hex(ROUTER.toLowerCase()))).toBe(KEY);
    expect(sessionKey(OWNER, 1, ROUTER)).not.toBe(KEY);
    expect(sessionKey(OWNER, 31337, "0x0000000000000000000000000000000000000001")).not.toBe(KEY);
  });

  it("an unknown key reads as ONE shared empty session (a stable snapshot for useSyncExternalStore)", () => {
    const a = readSession(KEY);
    const b = readSession("nobody:1:0x0");
    expect(a).toBe(b);
    expect(a).toMatchObject({
      generation: 0, review: null, recipientInput: "", allowance: null, approveState: "idle", approveHash: null,
      signState: "idle", reviewError: null, phase: "idle", orderHash: undefined, backendStatus: undefined,
      submitError: null, retryable: true, canReplay: false, replay: { state: "idle", note: null }, signed: null,
    });
  });

  it("patch merges into one key, notifies its subscribers and never touches another key", () => {
    const seen: number[] = [];
    const off = subscribeSession(KEY, () => seen.push(readSession(KEY).generation));
    patchSession(KEY, { phase: "encrypting" });
    patchSession(KEY, { orderHash: `0x${"ab".repeat(32)}` });
    expect(readSession(KEY)).toMatchObject({ phase: "encrypting", orderHash: `0x${"ab".repeat(32)}`, signState: "idle" });
    expect(seen).toEqual([0, 0]);
    patchSession("other", { phase: "submitted" });
    expect(seen).toEqual([0, 0]); // another wallet's session is not our business
    expect(readSession(KEY).phase).toBe("encrypting");
    off();
    patchSession(KEY, { phase: "submitting" });
    expect(seen).toEqual([0, 0]); // unsubscribed
  });

  it("reset clears everything AND moves the generation, so work started earlier is no longer current", () => {
    patchSession(KEY, { phase: "submitting", orderHash: `0x${"ab".repeat(32)}`, signed: { order: {}, signature: "0xsig", digest: "0xd" } as never });
    const before = readSession(KEY).generation;
    resetSession(KEY);
    const after = readSession(KEY);
    expect(after).toMatchObject({ phase: "idle", orderHash: undefined, signed: null, review: null, canReplay: false });
    expect(after.generation).toBe(before + 1);
    expect(isCurrent(KEY, before)).toBe(false);
    expect(isCurrent(KEY, after.generation)).toBe(true);
  });

  it("a late callback of an older generation cannot write, whatever it patches", () => {
    const mine = readSession(KEY).generation;
    patchSession(KEY, { signState: "pending" });
    resetSession(KEY); // "Hủy" while the wallet was open
    if (isCurrent(KEY, mine)) patchSession(KEY, { signState: "signed", signed: { order: {}, signature: "0xsig", digest: "0xd" } as never });
    expect(readSession(KEY).signState).toBe("idle");
    expect(readSession(KEY).signed).toBeNull();
  });

  it("useSwapSession re-renders on every patch/reset, follows the key, and reads empty without one", () => {
    const { result, rerender } = renderHook(({ key }: { key: string | null }) => useSwapSession(key), {
      initialProps: { key: KEY } as { key: string | null },
    });
    expect(result.current).toMatchObject({ generation: 0, phase: "idle" });
    act(() => patchSession(KEY, { phase: "submitting" }));
    expect(result.current.phase).toBe("submitting");
    act(() => resetSession(KEY));
    expect(result.current).toMatchObject({ generation: 1, phase: "idle" });
    rerender({ key: null });
    expect(result.current.generation).toBe(0); // no key → the shared empty session
    rerender({ key: "someone-else" });
    expect(result.current).toMatchObject({ generation: 0, phase: "idle" });
  });

  it("subscribeSession returns an unsubscribe that also drops the listener set when it empties", () => {
    const l = vi.fn();
    const off = subscribeSession(KEY, l);
    patchSession(KEY, { phase: "encrypting" });
    expect(l).toHaveBeenCalledTimes(1);
    off();
    off(); // idempotent
    patchSession(KEY, { phase: "submitting" });
    expect(l).toHaveBeenCalledTimes(1);
  });
});
