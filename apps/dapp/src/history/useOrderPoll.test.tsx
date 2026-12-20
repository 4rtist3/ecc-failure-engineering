// @vitest-environment jsdom
import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useOrderPoll } from "./useOrderPoll.js";

const H = "0x" + "ab".repeat(32);
const T = "0x" + "cd".repeat(32);
const res = (status: string, tx: string | null = null) => new Response(JSON.stringify({ orderHash: H, status, txHash: tx, createdAt: "t" }));
const resFor = (hash: string, status: string, tx: string | null = null) =>
  new Response(JSON.stringify({ orderHash: hash, status, txHash: tx, createdAt: "t" }));

afterEach(() => vi.unstubAllGlobals());

describe("useOrderPoll (UI05/UI06)", () => {
  it("auto-polls until a terminal status and exposes the tx hash", async () => {
    const seq = ["received", "submitted", "submitted", "confirmed"];
    const fetchMock = vi.fn(async (_url: string) => res(seq.shift() ?? "confirmed", T));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrderPoll(H, "http://api", { baseMs: 5, maxMs: 20 }));
    await waitFor(() => expect(result.current.status).toBe("confirmed"), { timeout: 3000 });
    expect(result.current.txHash).toBe(T);
    const calls = fetchMock.mock.calls.length;
    await act(async () => { await new Promise((r) => setTimeout(r, 40)); });
    expect(fetchMock.mock.calls.length).toBe(calls); // stopped after terminal
    // 14B-50: the poller now hands fetchOrder an AbortSignal, so the request carries a second argument.
    expect(fetchMock).toHaveBeenLastCalledWith(`http://api/orders/${H}`, expect.objectContaining({ signal: expect.any(AbortSignal) }));
  });

  it("keeps the last known status and flags offline when the backend is down", async () => {
    let n = 0;
    vi.stubGlobal("fetch", vi.fn(async () => (n++ === 0 ? res("submitted") : new Response("", { status: 503 }))));
    const { result } = renderHook(() => useOrderPoll(H, "http://api", { baseMs: 5, maxMs: 10 }));
    await waitFor(() => expect(result.current.offline).toBe(true), { timeout: 3000 });
    expect(result.current.status).toBe("submitted");
  });

  it("does nothing without an order hash", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrderPoll(undefined, "http://api"));
    expect(result.current.status).toBe("received");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("a session that has no order hash never inherits the previous order's status", async () => {
    const fetchMock = vi.fn(async () => res("confirmed", T));
    vi.stubGlobal("fetch", fetchMock);
    const { result, rerender } = renderHook(({ hash }: { hash?: string }) => useOrderPoll(hash, "http://api", { baseMs: 5, maxMs: 10 }), {
      initialProps: { hash: H } as { hash?: string },
    });
    await waitFor(() => expect(result.current.status).toBe("confirmed"));
    rerender({ hash: undefined }); // "Lệnh mới" / a wallet change: the session has no order at all
    expect(result.current.status).toBe("received");
    expect(result.current.txHash).toBeNull();
    expect(result.current.offline).toBe(false);
  });

  it("stops at the horizon and says so; a manual refresh clears the flag only when the order is settled", async () => {
    const fetchMock = vi.fn(async () => res("pending_unknown"));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrderPoll(H, "http://api", { baseMs: 1, maxMs: 2, maxAttempts: 4 }));
    await waitFor(() => expect(result.current.stalled).toBe(true), { timeout: 3000 });
    expect(fetchMock).toHaveBeenCalledTimes(4); // the horizon, not "until the tab closes"
    expect(result.current.status).toBe("pending_unknown");

    fetchMock.mockImplementation(async () => res("pending_unknown"));
    await act(async () => { await result.current.refresh(); });
    expect(result.current.stalled).toBe(true); // still unsettled: the flag stays

    fetchMock.mockImplementation(async () => res("confirmed"));
    await act(async () => { await result.current.refresh(); });
    expect(result.current.status).toBe("confirmed");
    expect(result.current.stalled).toBe(false);
  });

  it("manual refresh re-reads the same hash (never a new order)", async () => {
    const fetchMock = vi.fn(async (_url: string) => res("received"));
    vi.stubGlobal("fetch", fetchMock);
    const { result } = renderHook(() => useOrderPoll(H, "http://api", { baseMs: 50, maxMs: 50 }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await act(async () => { await result.current.refresh(); });
    expect(fetchMock.mock.calls.every((c) => c[0] === `http://api/orders/${H}`)).toBe(true);
  });

  it("a refresh that lands after the hash changed cannot clear the new order's stalled flag", async () => {
    let openGate = () => {};
    const gate = new Promise<void>((resolve) => { openGate = resolve; });
    // A settles, but only when the test says so; B never settles.
    const fetchMock = vi.fn(async (url: string) => {
      if (url.endsWith(H)) { await gate; return resFor(H, "confirmed", T); }
      return resFor(T, "pending_unknown");
    });
    vi.stubGlobal("fetch", fetchMock);
    const { result, rerender } = renderHook(
      ({ hash }: { hash: string }) => useOrderPoll(hash, "http://api", { baseMs: 1, maxMs: 2, maxAttempts: 2 }),
      { initialProps: { hash: H } as { hash: string } },
    );
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(`http://api/orders/${H}`, expect.objectContaining({ signal: expect.any(AbortSignal) })));
    let late!: Promise<void>;
    await act(async () => { late = result.current.refresh(); }); // a manual refresh for A, still in flight

    rerender({ hash: T }); // the user moves on to an order that never settles
    await waitFor(() => expect(result.current.stalled).toBe(true), { timeout: 3000 });

    await act(async () => { openGate(); await late; });
    expect(result.current.status).toBe("pending_unknown"); // B's own status, never A's
    expect(result.current.stalled).toBe(true); // B is still unsettled: A's late answer must not vouch for it
  });

  it("N02: seeds the status the backend already reported, and a new hash never inherits the old order's state", async () => {
    const fetchMock = vi.fn(async (url: string) => res(url.endsWith(H) ? "submitted" : "confirmed"));
    vi.stubGlobal("fetch", fetchMock);
    const { result, rerender } = renderHook(
      ({ hash, initial }: { hash: string; initial?: string }) =>
        useOrderPoll(hash, "http://api", { baseMs: 5, maxMs: 10, initialStatus: initial }),
      { initialProps: { hash: H, initial: "validated" } as { hash: string; initial?: string } },
    );
    expect(result.current.status).toBe("validated"); // what the 202 said — not "received"
    await waitFor(() => expect(result.current.status).toBe("submitted"));
    rerender({ hash: T, initial: "received" });
    await waitFor(() => expect(result.current.status).toBe("confirmed"));
    expect(result.current.txHash).toBeNull();
    expect(result.current.offline).toBe(false);
  });

  it("14B-50: unmounting cancels the pending backoff — no extra GET for a hash nobody watches any more", async () => {
    const fetchMock = vi.fn(async () => res("submitted")); // never terminal: the poller sleeps between reads
    vi.stubGlobal("fetch", fetchMock);
    const { unmount } = renderHook(() => useOrderPoll(H, "http://api", { baseMs: 30, maxMs: 30, maxAttempts: 50 }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    unmount();
    await act(async () => { await new Promise((r) => setTimeout(r, 200)); });
    // The old code left the sleep running: when it fired, the generator read the order one more time.
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
