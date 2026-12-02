// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LiquidityPanel } from "./LiquidityPanel.js";

const base = {
  reserveA: 1000n, reserveB: 2000n, totalLp: 1000n, lpBalance: 100n,
  decimalsA: 0, decimalsB: 0, onApprove: vi.fn(), onAdd: vi.fn(), onRemove: vi.fn(),
};

describe("LiquidityPanel", () => {
  it("quotes add at the pool ratio and shows fee/rounding (UI12)", () => {
    render(<LiquidityPanel {...base} phase="idle" />);
    fireEvent.change(screen.getByLabelText("amountA"), { target: { value: "100" } });
    expect(screen.getByTestId("add-quote")).toHaveTextContent("200"); // 1:2 ratio
    expect(screen.getByTestId("add-quote")).toHaveTextContent(/phí 3\/1000|làm tròn/i);
  });

  it("shows receipt and error states", () => {
    const { rerender } = render(<LiquidityPanel {...base} phase="done" />);
    expect(screen.getByTestId("lp-receipt")).toBeInTheDocument();
    rerender(<LiquidityPanel {...base} phase="error" error="Insufficient LP" />);
    expect(screen.getByTestId("lp-error")).toHaveTextContent("Insufficient LP");
    rerender(<LiquidityPanel {...base} phase="approving" />);
    expect(screen.getByTestId("lp-pending")).toBeInTheDocument();
  });
});
