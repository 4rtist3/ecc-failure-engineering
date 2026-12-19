// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { SubmitPanel } from "./SubmitPanel.js";

describe("SubmitPanel", () => {
  it("shows received/waiting (not success) with orderHash after submit (UI05)", () => {
    render(<SubmitPanel phase="submitted" orderHash="0xHASH" />);
    expect(screen.getByTestId("submit-phase")).toHaveTextContent(/chưa phải swap thành công/i);
    expect(screen.getByTestId("order-hash")).toHaveTextContent("0xHASH");
  });

  it("offers an idempotent retry on a transport/backend error and never shows success", () => {
    const onRetry = vi.fn();
    render(<SubmitPanel phase="error" error="fetch failed" onRetry={onRetry} />);
    expect(screen.getByTestId("submit-error")).toHaveTextContent("fetch failed");
    expect(screen.getByTestId("submit-phase")).not.toHaveTextContent(/thành công/i);
    screen.getByRole("button", { name: /thử gửi lại/i }).click();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("offers no retry for a terminal refusal (L5: the same signed order can never run again)", () => {
    const onRetry = vi.fn();
    render(<SubmitPanel phase="error" error="Lệnh này đã bị từ chối trước đó" retryable={false} onRetry={onRetry} />);
    expect(screen.getByTestId("submit-error")).toHaveTextContent(/từ chối/);
    expect(screen.queryByRole("button", { name: /thử gửi lại/i })).toBeNull();
    expect(screen.getByTestId("submit-not-retryable")).toHaveTextContent(/ký một lệnh mới/i);
    expect(onRetry).not.toHaveBeenCalled();
  });

  it("offers the replay probe only for a submitted order whose signature is still held (SEC-L01 demo step)", () => {
    const onReplay = vi.fn();
    const { rerender } = render(<SubmitPanel phase="submitted" orderHash="0xHASH" />);
    expect(screen.queryByTestId("replay-button")).toBeNull(); // no probe without a handler
    rerender(<SubmitPanel phase="error" orderHash="0xHASH" onReplay={onReplay} />);
    expect(screen.queryByTestId("replay-button")).toBeNull(); // not after a failed submit
    rerender(<SubmitPanel phase="submitted" orderHash="0xHASH" onReplay={onReplay} replay={{ state: "idle", note: null }} />);
    fireEvent.click(screen.getByTestId("replay-button"));
    expect(onReplay).toHaveBeenCalledTimes(1);
  });

  it("shows the probe verdict: calm for the idempotent answer, an alert for anything else", () => {
    const onReplay = vi.fn();
    const { rerender } = render(<SubmitPanel phase="submitted" orderHash="0xHASH" onReplay={onReplay} replay={{ state: "pending", note: null }} />);
    expect(screen.getByTestId("replay-button")).toBeDisabled();
    rerender(<SubmitPanel phase="submitted" orderHash="0xHASH" onReplay={onReplay} replay={{ state: "same", note: "cùng hash" }} />);
    expect(screen.getByTestId("replay-note")).toHaveTextContent("cùng hash");
    expect(screen.getByTestId("replay-note")).not.toHaveAttribute("role", "alert");
    rerender(<SubmitPanel phase="submitted" orderHash="0xHASH" onReplay={onReplay} replay={{ state: "other", note: "hash khác" }} />);
    expect(screen.getByTestId("replay-note")).toHaveAttribute("role", "alert");
  });

  it("N02: shows the status the backend itself reported for the accepted order — never an invented one", () => {
    const { rerender } = render(<SubmitPanel phase="submitted" orderHash="0xHASH" />);
    expect(screen.queryByTestId("backend-status")).toBeNull(); // nothing was reported → nothing is shown
    rerender(<SubmitPanel phase="submitted" orderHash="0xHASH" backendStatus="validated" />);
    expect(screen.getByTestId("backend-status")).toHaveTextContent("validated");
    // a re-sent order may already be terminal: the panel says what the backend said, it does not re-interpret it
    rerender(<SubmitPanel phase="submitted" orderHash="0xHASH" backendStatus="confirmed" />);
    expect(screen.getByTestId("backend-status")).toHaveTextContent("confirmed");
    expect(screen.getByTestId("submit-phase")).toHaveTextContent(/chưa phải swap thành công/i);
  });
});
