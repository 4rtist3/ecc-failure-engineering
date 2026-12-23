// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { PoolTrades } from "./PoolTrades.js";
import { createAppConfig } from "../wagmi.js";
import type { AppConfig } from "../lib/config.js";
import type { PoolEvent } from "../lib/poolEvents.js";

const A = "0x1111111111111111111111111111111111111111";
const CONFIG: AppConfig = {
  chainId: 31337, profile: "standard",
  router: "0x5FbDB2315678afecb367f032d93F642f64180aa3", pool: "0x0000000000000000000000000000000000000abc",
  faucet: "0x0000000000000000000000000000000000000def",
  tokenA: { address: A, symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
} as AppConfig;
const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;
const swap = (o: Partial<PoolEvent>): PoolEvent => ({ id: "x", kind: "swap", blockNumber: 1n, time: 1_700_000_000, txHash: tx(1), logIndex: 0, recipient: "0xr", ...o });

function renderTrades(events: PoolEvent[]) {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={new QueryClient()}><PoolTrades config={CONFIG} loadFeed={async () => events} /></QueryClientProvider>
    </WagmiProvider>,
  );
}

describe("PoolTrades — recent swaps in the 3-column exchange shape", () => {
  it("lists only swaps (newest first), price = out/in in human units, colour by side", async () => {
    renderTrades([
      swap({ id: "s1", tokenIn: A, amountIn: 10n * 10n ** 18n, amountOut: 19_900_000n }), // sold LBA → red
      { id: "m", kind: "add", blockNumber: 1n, time: 1, txHash: tx(2), logIndex: 1, recipient: "0xlp" }, // not a trade
      swap({ id: "s2", tokenIn: CONFIG.tokenB.address, amountIn: 2_000_000n, amountOut: 10n ** 18n }), // bought LBA → green
    ]);
    const rows = await screen.findAllByTestId("trade-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveAttribute("data-side", "sell");
    expect(rows[0]).toHaveTextContent("1.99"); // 19.9 LBB / 10 LBA
    expect(rows[0]).toHaveTextContent("10 LBA");
    expect(rows[0]).toHaveTextContent("22:13:20"); // UTC: the column says so once, in the panel's footnote
    expect(rows[1]).toHaveAttribute("data-side", "buy");
    expect(rows[1]).toHaveTextContent("0.5"); // 1 LBA / 2 LBB
  });
  it("says so when the pool has no swap yet", async () => {
    renderTrades([{ id: "m", kind: "add", blockNumber: 1n, time: 1, txHash: tx(2), logIndex: 1, recipient: "0xlp" }]);
    expect(await screen.findByTestId("trades-empty")).toBeInTheDocument();
  });
});
