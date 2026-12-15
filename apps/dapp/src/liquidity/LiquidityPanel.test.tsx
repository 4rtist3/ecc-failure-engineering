// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LiquidityPanel, parseAmount } from "./LiquidityPanel.js";

const base = {
  symbols: ["LBA", "LBB"] as [string, string], reserveA: 1000n, reserveB: 2000n, totalLp: 1000n, lpBalance: 100n,
  decimalsA: 0, decimalsB: 0, onApprove: vi.fn(), onAdd: vi.fn(), onRemove: vi.fn(),
};
const type = (v: string) => fireEvent.change(screen.getByLabelText("amountA"), { target: { value: v } });

describe("LiquidityPanel", () => {
  it("quotes add at the pool ratio and shows fee/rounding (UI12)", () => {
    render(<LiquidityPanel {...base} phase="idle" />);
    type("100");
    expect(screen.getByTestId("add-quote")).toHaveTextContent("200"); // 1:2 ratio
    expect(screen.getByTestId("add-quote")).toHaveTextContent(/tỉ lệ pool|làm tròn/i);
    expect(screen.getByTestId("add-quote")).toHaveTextContent(/min/);
  });

  it("shows receipt and error states", () => {
    const { rerender } = render(<LiquidityPanel {...base} phase="done" />);
    expect(screen.getByTestId("lp-receipt")).toBeInTheDocument();
    rerender(<LiquidityPanel {...base} phase="error" error="Insufficient LP" />);
    expect(screen.getByTestId("lp-error")).toHaveTextContent("Insufficient LP");
    rerender(<LiquidityPanel {...base} phase="approving" />);
    expect(screen.getByTestId("lp-pending")).toBeInTheDocument();
  });

  it("approves BOTH tokens for the exact amounts and gates Add behind it", () => {
    const onApprove = vi.fn(), onAdd = vi.fn();
    render(<LiquidityPanel {...base} allowanceA={0n} allowanceB={5000n} onApprove={onApprove} onAdd={onAdd} phase="idle" />);
    type("10");
    expect(screen.getByRole("button", { name: /thêm thanh khoản/i })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /approve token cho pool/i }));
    expect(onApprove).toHaveBeenCalledWith(10n, 20n);
    expect(onAdd).not.toHaveBeenCalled();
  });

  it("does not need a new approve when both allowances already cover the amounts", () => {
    render(<LiquidityPanel {...base} allowanceA={10n} allowanceB={20n} phase="idle" />);
    type("10");
    expect(screen.queryByRole("button", { name: /approve/i })).toBeNull();
    expect(screen.getByRole("button", { name: /thêm thanh khoản/i })).not.toBeDisabled();
  });

  it("blocks add when the owner balance is too low", () => {
    render(<LiquidityPanel {...base} balanceA={5n} balanceB={9999n} allowanceA={9999n} allowanceB={9999n} phase="idle" />);
    type("10");
    expect(screen.getByTestId("lp-low-balance")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /thêm thanh khoản/i })).toBeDisabled();
  });

  it("removes the selected share of the LP balance, never more than owned", () => {
    const onRemove = vi.fn();
    render(<LiquidityPanel {...base} lpBalance={400n * 10n ** 18n} onRemove={onRemove} phase="idle" />);
    expect(screen.getByTestId("lp-balance")).toHaveTextContent("400");
    fireEvent.click(screen.getByRole("button", { name: /rút 25%/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Rút 25% LP$/ }));
    expect(onRemove).toHaveBeenCalledWith(100n * 10n ** 18n);
    fireEvent.click(screen.getByRole("button", { name: /rút 50%/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Rút 50% LP$/ }));
    expect(onRemove).toHaveBeenLastCalledWith(200n * 10n ** 18n);
  });

  it("never divides by zero when the pool has no supply yet", () => {
    render(<LiquidityPanel {...base} reserveA={0n} reserveB={0n} totalLp={0n} lpBalance={0n} phase="idle" />);
    type("10");
    expect(screen.queryByTestId("add-quote")).toBeNull();
    expect(screen.getByRole("button", { name: /^Rút 100% LP$/ })).toBeDisabled();
  });
});

describe("parseAmount", () => {
  it("rejects malformed input, too many decimals and zero", () => {
    expect(parseAmount("", 18)).toEqual({ value: null, error: null });
    expect(parseAmount("1e3", 18).error).toBeTruthy();
    expect(parseAmount("1.2345678", 6).error).toBeTruthy();
    expect(parseAmount("1.234567", 6).value).toBe(1_234_567n);
    expect(parseAmount("0", 18)).toEqual({ value: null, error: null });
    expect(parseAmount("1.5", 6)).toEqual({ value: 1_500_000n, error: null });
  });
});
