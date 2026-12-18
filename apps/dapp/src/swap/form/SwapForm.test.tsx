// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SwapForm } from "./SwapForm.js";


const tokens: [any, any] = [
  { symbol: "LBA", address: "0xA", decimals: 18 },
  { symbol: "LBB", address: "0xB", decimals: 6 },
];

describe("SwapForm", () => {
  it("rejects zero/invalid amount and shows no quote (UI08)", async () => {
    const onQuote = vi.fn(async () => ({ amountOut: 5n, blockNumber: 1n }));
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "0" } });
    expect(await screen.findByRole("alert")).toHaveTextContent(/lớn hơn 0/i);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1e3" } });
    expect(await screen.findByRole("alert")).toHaveTextContent(/không hợp lệ/i);
    expect(screen.queryByTestId("quote-block")).toBeNull();
    expect(onQuote).not.toHaveBeenCalled();
  });

  it("renders the quote block for a valid amount", async () => {
    const onQuote = vi.fn(async () => ({ amountOut: 2_000_000n, blockNumber: 1n }));
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1.5" } });
    await waitFor(() => expect(screen.getByTestId("quote-out")).toHaveTextContent("2"));
    expect(onQuote).toHaveBeenCalledWith({ amountIn: 1_500_000_000_000_000_000n, tokenIn: "0xA" });
  });

  it("does not apply a stale quote (UI07)", async () => {
    const onQuote = vi.fn(async () => null); // quoter deems it stale
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1.5" } });
    await waitFor(() => expect(onQuote).toHaveBeenCalled());
    expect(screen.queryByTestId("quote-block")).toBeNull();
  });

  it("clamps invalid slippage and refuses to review when minAmountOut rounds to 0 (#4, L2)", async () => {
    const onReview = vi.fn();
    const onQuote = vi.fn(async () => ({ amountOut: 1_000_000n, blockNumber: 1n }));
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={onReview} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1.5" } });
    await waitFor(() => expect(screen.getByTestId("quote-block")).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText("slippage-bps"), { target: { value: "99999" } }); // clamped to 10000 bps => minOut 0
    expect(screen.getByTestId("min-out-zero")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /xem lại/i })).toBeDisabled();
    expect(onReview).not.toHaveBeenCalled();
  });


  it("resets the quote when the pair is flipped and re-quotes for the new token-in (UI07)", async () => {
    const onQuote = vi.fn(async (p) => ({ amountOut: p.tokenIn === "0xA" ? 5n : 7n, blockNumber: 1n }));
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1.5" } });
    await waitFor(() => expect(screen.getByTestId("quote-out")).toHaveTextContent("5"));
    fireEvent.click(screen.getByRole("button", { name: /đổi chiều/i }));
    await waitFor(() => expect(screen.getByTestId("quote-out")).toHaveTextContent("7"));
    expect(onQuote).toHaveBeenLastCalledWith({ amountIn: 1_500_000n, tokenIn: "0xB" }); // 6 decimals of LBB
    expect(screen.getByTestId("token-in")).toHaveTextContent("LBB");
  });

  it("shows a quote error (not a stale or broken number) when the backend fails", async () => {
    const onQuote = vi.fn(async () => { throw new Error("boom"); });
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "2" } });
    expect(await screen.findByTestId("quote-error")).toBeInTheDocument();
    expect(screen.queryByTestId("quote-block")).toBeNull();
    expect(screen.queryByTestId("quote-loading")).toBeNull();
  });

  it("ignores a late stale answer that arrives after a newer quote", async () => {
    let resolveFirst: (v: { amountOut: bigint; blockNumber: bigint }) => void = () => {};
    const onQuote = vi.fn(async (p: { amountIn: bigint }) =>
      p.amountIn === 1_000_000_000_000_000_000n ? new Promise<{ amountOut: bigint; blockNumber: bigint }>((r) => { resolveFirst = r; }) : { amountOut: 9n, blockNumber: 2n });
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1" } });
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "2" } });
    await waitFor(() => expect(screen.getByTestId("quote-out")).toHaveTextContent("9"));
    resolveFirst({ amountOut: 1n, blockNumber: 1n });
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByTestId("quote-out")).toHaveTextContent("9"); // the stale answer did not clobber it
  });

  it("shows the quote block number the backend answered for", async () => {
    render(<SwapForm tokens={tokens} onQuote={async () => ({ amountOut: 1n, blockNumber: 42n })} onReview={vi.fn()} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1" } });
    expect(await screen.findByTestId("quote-block-number")).toHaveTextContent("42");
  });
});
