// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { HistoryPanel } from "./HistoryPanel.js";

const base = { orderHash: "0xHASH", onRefresh: vi.fn() };

describe("HistoryPanel", () => {
  it("does not mark success for 202/received/submitted (UI05)", () => {
    render(<HistoryPanel {...base} status="received" />);
    expect(screen.queryByTestId("swap-success")).toBeNull();
    render(<HistoryPanel {...base} status="submitted" />);
    expect(screen.queryByTestId("swap-success")).toBeNull();
  });

  it("marks success only for confirmed", () => {
    render(<HistoryPanel {...base} status="confirmed" />);
    expect(screen.getByTestId("swap-success")).toBeInTheDocument();
  });

  it("renders pending_unknown and reverted distinctly", () => {
    const { rerender } = render(<HistoryPanel {...base} status="pending_unknown" />);
    expect(screen.getByTestId("order-status")).toHaveTextContent(/không gửi lại/i);
    rerender(<HistoryPanel {...base} status="reverted" />);
    expect(screen.getByTestId("order-status")).toHaveTextContent(/revert/i);
  });

  it("refreshes by hash without creating a new order (UI06)", () => {
    const onRefresh = vi.fn();
    render(<HistoryPanel {...base} status="submitted" onRefresh={onRefresh} />);
    screen.getByRole("button", { name: /làm mới/i }).click();
    expect(onRefresh).toHaveBeenCalledWith("0xHASH");
  });
});
