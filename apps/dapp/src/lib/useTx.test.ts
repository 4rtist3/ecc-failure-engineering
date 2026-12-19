// @vitest-environment jsdom
import { renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { TX_DEADLINE_SECONDS, useTx, type TxParams } from "./useTx.js";

const h = vi.hoisted(() => ({
  writeContractAsync: vi.fn(),
  waitForTransactionReceipt: vi.fn(),
  getBlock: vi.fn(),
  client: null as null | { waitForTransactionReceipt: unknown; getBlock: unknown },
}));

vi.mock("wagmi", () => ({
  usePublicClient: () => h.client,
  useWriteContract: () => ({ writeContractAsync: h.writeContractAsync }),
}));

const HASH = `0x${"ab".repeat(32)}`;
const PARAMS = { address: "0x0000000000000000000000000000000000000001", abi: [], functionName: "drip" } as unknown as TxParams;
const message = (r: unknown) => (r as { message: string }).message;

beforeEach(() => {
  h.writeContractAsync.mockReset();
  h.waitForTransactionReceipt.mockReset();
  h.getBlock.mockReset();
  h.client = { waitForTransactionReceipt: h.waitForTransactionReceipt, getBlock: h.getBlock };
});

describe("useTx (M08: only a receipt that says success may be called done)", () => {
  it("is ok only when a receipt exists and its status is success", async () => {
    h.writeContractAsync.mockResolvedValue(HASH);
    h.waitForTransactionReceipt.mockResolvedValue({ status: "success" });
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toEqual({ ok: true, hash: HASH, receipt: "success" });
    expect(h.waitForTransactionReceipt).toHaveBeenCalledWith({ hash: HASH, timeout: 120_000 });
  });

  it("a mined-but-reverted transaction is a failure, never a success", async () => {
    h.writeContractAsync.mockResolvedValue(HASH);
    h.waitForTransactionReceipt.mockResolvedValue({ status: "reverted" });
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toMatchObject({ ok: false, hash: HASH, receipt: "reverted" });
    expect(message(r)).toMatch(/revert/i);
  });

  it("a broadcast transaction whose receipt cannot be read keeps its hash and is 'unknown'", async () => {
    h.writeContractAsync.mockResolvedValue(HASH);
    h.waitForTransactionReceipt.mockRejectedValue(new Error("timed out"));
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toMatchObject({ ok: false, hash: HASH, receipt: "unknown" });
    expect(message(r)).toContain(HASH);
    expect(message(r)).toMatch(/chưa đọc được receipt/i);
  });

  it("without an RPC client a broadcast transaction is 'unknown', not done", async () => {
    h.client = null;
    h.writeContractAsync.mockResolvedValue(HASH);
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toMatchObject({ ok: false, hash: HASH, receipt: "unknown" });
    expect(h.waitForTransactionReceipt).not.toHaveBeenCalled();
  });

  it("a wallet refusal broadcasts nothing: no hash, receipt 'none'", async () => {
    h.writeContractAsync.mockRejectedValue(new Error("User rejected the request."));
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toMatchObject({ ok: false, hash: null, receipt: "none" });
    expect(message(r)).toMatch(/từ chối/i);
    expect(h.waitForTransactionReceipt).not.toHaveBeenCalled();
  });

  it("any other write error is 'unknown', never 'none': the transaction may already have reached the node", async () => {
    h.writeContractAsync.mockRejectedValue(new Error("fetch failed"));
    const { result } = renderHook(() => useTx());
    const r = await result.current.run(PARAMS);
    expect(r).toMatchObject({ ok: false, hash: null, receipt: "unknown" });
    expect(message(r)).toMatch(/chưa rõ/i);
    expect(h.waitForTransactionReceipt).not.toHaveBeenCalled();
  });

  it("a refusal is recognised by its error name too (viem's UserRejectedRequestError)", async () => {
    const e = new Error("request cancelled");
    e.name = "UserRejectedRequestError";
    h.writeContractAsync.mockRejectedValue(e);
    const { result } = renderHook(() => useTx());
    expect(await result.current.run(PARAMS)).toMatchObject({ ok: false, hash: null, receipt: "none" });
  });

  it("deadline is the chain's block timestamp + 10 minutes, or the wall clock without an RPC", async () => {
    h.getBlock.mockResolvedValue({ timestamp: 1_700_000_000n });
    const { result, rerender } = renderHook(() => useTx());
    expect(await result.current.deadline()).toBe(1_700_000_000n + TX_DEADLINE_SECONDS);
    h.client = null;
    rerender();
    const before = BigInt(Math.floor(Date.now() / 1000));
    const d = await result.current.deadline();
    expect(d).toBeGreaterThanOrEqual(before + TX_DEADLINE_SECONDS);
    expect(d).toBeLessThanOrEqual(before + TX_DEADLINE_SECONDS + 5n);
  });
});
