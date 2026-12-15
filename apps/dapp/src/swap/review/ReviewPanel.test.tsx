// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ReviewPanel } from "./ReviewPanel.js";

const order = { recipient: "0xRECIP", minOut: "990", deadline: "1893456000", amountIn: 1000n };
const h = { onApprove: vi.fn(), onSign: vi.fn(), onReject: vi.fn() };

describe("ReviewPanel", () => {
  it("shows recipient/minOut/deadline before signing (U03)", () => {
    render(<ReviewPanel order={order} allowance={0n} approveState="idle" signState="idle" {...h} />);
    expect(screen.getByTestId("recipient")).toHaveTextContent("0xRECIP");
    expect(screen.getByTestId("min-out")).toHaveTextContent("990");
    expect(screen.getByTestId("deadline")).toHaveTextContent("1893456000");
  });

  it("shows rejected and never submitted on user reject (UI03)", () => {
    render(<ReviewPanel order={order} allowance={1000n} approveState="done" signState="rejected" {...h} />);
    expect(screen.getByTestId("sign-rejected")).toBeInTheDocument();
    expect(screen.queryByText(/submitted|đã gửi lên chain/i)).toBeNull();
  });

  it("does not offer re-approve when allowance is already sufficient (UI04)", () => {
    render(<ReviewPanel order={order} allowance={1000n} approveState="idle" signState="idle" {...h} />);
    expect(screen.queryByRole("button", { name: /approve/i })).toBeNull();
    expect(screen.getByRole("button", { name: /ký lệnh/i })).toBeInTheDocument();
  });
  it("offers Approve Router when allowance is short (UI04)", () => {
    render(<ReviewPanel order={order} allowance={0n} approveState="idle" signState="idle" {...h} />);
    expect(screen.getByRole("button", { name: /approve router/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /ký lệnh/i })).toBeNull();
  });

  it("waits for the on-chain allowance before offering Approve or Sign (no flash of the wrong button)", () => {
    render(<ReviewPanel order={order} allowance={null} approveState="idle" signState="idle" {...h} />);
    expect(screen.getByTestId("allowance-loading")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /ký lệnh/i })).toBeDisabled();
    expect(screen.queryByRole("button", { name: /approve router/i })).toBeNull();
  });
  it("shows a backend/wallet error without claiming the order was sent", () => {
    render(<ReviewPanel order={order} allowance={1000n} approveState="idle" signState="idle" error="RPC timeout" {...h} />);
    expect(screen.getByTestId("review-error")).toHaveTextContent("RPC timeout");
    expect(screen.queryByTestId("sign-rejected")).toBeNull();
  });
});
