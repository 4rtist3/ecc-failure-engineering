// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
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
});
