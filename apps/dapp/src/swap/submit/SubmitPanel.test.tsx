// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SubmitPanel } from "./SubmitPanel.js";

describe("SubmitPanel", () => {
  it("shows received/waiting (not success) with orderHash after submit (UI05)", () => {
    render(<SubmitPanel phase="submitted" orderHash="0xHASH" />);
    expect(screen.getByTestId("submit-phase")).toHaveTextContent(/chưa phải swap thành công/i);
    expect(screen.getByTestId("order-hash")).toHaveTextContent("0xHASH");
  });
});
