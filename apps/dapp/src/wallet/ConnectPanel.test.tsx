// @vitest-environment jsdom
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ConnectPanel } from "./ConnectPanel.js";

const base = { expectedChainId: 31337, onConnect: vi.fn(), onDisconnect: vi.fn() };

describe("ConnectPanel", () => {
  it("shows a connect button when no wallet (UI01)", () => {
    render(<ConnectPanel {...base} />);
    expect(screen.getByRole("button", { name: /kết nối/i })).toBeInTheDocument();
    expect(screen.queryByTestId("can-sign")).toBeNull();
  });

  it("blocks signing and guides on wrong chain (UI01)", () => {
    render(<ConnectPanel {...base} address="0xabc" chainId={1} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/sai mạng/i);
    expect(screen.queryByTestId("can-sign")).toBeNull();
  });

  it("shows address and balance and allows signing on the right chain", () => {
    render(<ConnectPanel {...base} address="0xabc" chainId={31337} balance="12.5" />);
    expect(screen.getByTestId("address")).toHaveTextContent("0xabc");
    expect(screen.getByTestId("balance")).toHaveTextContent("12.5");
    expect(screen.getByTestId("can-sign")).toBeInTheDocument();
  });
});
