// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { App } from "./App.js";
import { createAppConfig } from "./wagmi.js";

function renderApp() {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  const qc = new QueryClient();
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={qc}>
        <App />
      </QueryClientProvider>
    </WagmiProvider>,
  );
}

describe("App", () => {
  it("renders the title and the connect gate (UI09)", () => {
    renderApp();
    expect(screen.getByRole("heading", { name: /ECC Lab Swap/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /kết nối/i })).toBeInTheDocument();
    expect(screen.queryByTestId("product-flow")).toBeNull(); // chưa connect
  });
});
