// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { App } from "./App.js";
import { createAppConfig } from "./wagmi.js";

const CONFIG = {
  chainId: 31337, router: "0x5FbDB2315678afecb367f032d93F642f64180aa3", pool: "0x0000000000000000000000000000000000000abc",
  tokenA: { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
};

function renderApp() {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  const qc = new QueryClient();
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={qc}><App /></QueryClientProvider>
    </WagmiProvider>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe("App", () => {
  it("renders the title and the connect gate when disconnected (UI09)", () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(CONFIG), { status: 200 })));
    renderApp();
    expect(screen.getByRole("heading", { name: /ECC Lab Swap/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /kết nối/i })).toBeInTheDocument();
    expect(screen.queryByTestId("product-flow")).toBeNull();
  });

  it("mounts the swap form and liquidity panel once connected (UI09)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(CONFIG), { status: 200 })));
    renderApp();
    fireEvent.click(screen.getByRole("button", { name: /kết nối/i }));
    await waitFor(() => expect(screen.getByTestId("product-flow")).toBeInTheDocument());
    expect(screen.getByLabelText("amount")).toBeInTheDocument(); // SwapForm mounted
    expect(screen.getByLabelText("liquidity")).toBeInTheDocument(); // LiquidityPanel mounted
  });
});
