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

  it("clamps invalid slippage so review never throws (#4)", async () => {
    const onReview = vi.fn();
    const onQuote = vi.fn(async () => ({ amountOut: 1_000_000n, blockNumber: 1n }));
    render(<SwapForm tokens={tokens} onQuote={onQuote} onReview={onReview} />);
    fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1.5" } });
    await waitFor(() => expect(screen.getByTestId("quote-block")).toBeInTheDocument());
    fireEvent.change(screen.getByLabelText("slippage-bps"), { target: { value: "99999" } }); // out of range
    expect(() => screen.getByRole("button", { name: /xem lại/i }).click()).not.toThrow();
    expect(onReview).toHaveBeenCalled();
  });

});
