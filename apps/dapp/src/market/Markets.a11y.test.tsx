// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { Markets } from "./Markets.js";
import { createAppConfig } from "../wagmi.js";
import type { AppConfig } from "../lib/config.js";
import type { PoolEvent } from "../lib/poolEvents.js";

const CONFIG: AppConfig = {
  chainId: 31337, profile: "standard",
  router: "0x5FbDB2315678afecb367f032d93F642f64180aa3", pool: "0x0000000000000000000000000000000000000abc",
  faucet: "0x0000000000000000000000000000000000000def",
  tokenA: { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
} as AppConfig;

function renderMarket(loadFeed: (pool: `0x${string}`) => Promise<PoolEvent[]>) {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={new QueryClient()}><Markets config={CONFIG} loadFeed={loadFeed} /></QueryClientProvider>
    </WagmiProvider>,
  );
}

const ev = (o: Partial<PoolEvent>): PoolEvent => ({
  id: "x", kind: "swap", blockNumber: 9n, time: 1_700_000_000, txHash: `0x${"1".padStart(64, "0")}`, logIndex: 0,
  recipient: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", ...o,
});

const labelled = (row: Element) => Array.from(row.querySelectorAll("td")).every((td) => td.hasAttribute("data-label"));

describe("Markets — every table keeps its semantics and its cell labels", () => {
  it("captions each table and keeps the header/cell roles in the markup", async () => {
    renderMarket(async () => [ev({ id: "a", tokenIn: CONFIG.tokenA.address, amountIn: 10n ** 19n, amountOut: 19_900_000n })]);
    expect(await screen.findAllByTestId("feed-row")).toHaveLength(1); // the feed table appears once the logs are read
    const tables = screen.getAllByRole("table");
    expect(tables).toHaveLength(3); // pairs · quote ladder · pool feed
    for (const table of tables) {
      expect(table.querySelector("caption")?.textContent).toBeTruthy();
      expect(within(table).getAllByRole("columnheader").length).toBeGreaterThan(0);
    }
    expect(within(tables[0]).getAllByRole("row")).toHaveLength(3); // header + the two directions of the pool
  });

  it("labels every cell, so a narrow screen can stack the rows without losing the header", async () => {
    renderMarket(async () => [ev({ id: "a", tokenIn: CONFIG.tokenA.address, amountIn: 10n ** 19n, amountOut: 19_900_000n })]);
    const pairs = screen.getAllByTestId("pair-row");
    expect(pairs).toHaveLength(2);
    const feed = await screen.findAllByTestId("feed-row");
    const ladder = Array.from(screen.getAllByRole("table")[1].querySelectorAll("tbody tr"));
    expect(ladder).toHaveLength(8);
    for (const row of [...pairs, ...feed, ...ladder]) expect(labelled(row)).toBe(true);
  });
});
