// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { Markets } from "./Markets.js";
import { PoolCurve } from "./PoolCurve.js";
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

function renderMarket(loadFeed?: (pool: `0x${string}`) => Promise<PoolEvent[]>) {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={new QueryClient()}><Markets config={CONFIG} {...(loadFeed ? { loadFeed } : {})} /></QueryClientProvider>
    </WagmiProvider>,
  );
}

const tx = (n: number) => `0x${n.toString(16).padStart(64, "0")}`;
const ev = (o: Partial<PoolEvent>): PoolEvent => ({ id: "x", kind: "swap", blockNumber: 1n, time: 1_700_000_000, txHash: tx(1), logIndex: 0, recipient: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", ...o });

describe("Markets (read-only: chain data only, nothing invented)", () => {
  it("renders the ticker, the quote table and an empty pool feed", async () => {
    renderMarket(async () => []);
    expect(screen.getByTestId("market-ticker")).toHaveTextContent("LBA/LBB");
    expect(screen.getByTestId("market-ticker")).toHaveTextContent("0.30%");
    expect(screen.getAllByTestId("pair-row")).toHaveLength(2); // the two directions of the one pool
    expect(screen.getByText("Cặp giao dịch")).toBeInTheDocument();
    expect(screen.getByTestId("spot-price")).toHaveTextContent("…"); // no RPC in the test → no made-up price
    expect(screen.getByText("Bảng quote on-chain")).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: /tác động giá/i })).toBeInTheDocument();
    expect(await screen.findByText("Pool chưa có giao dịch nào")).toBeInTheDocument();
    expect(screen.queryByTestId("pool-curve")).toBeNull(); // reserves unknown → skeleton, not a fake curve
  });

  it("lists the pool's Swap/Mint/Burn logs with volume read from them", async () => {
    renderMarket(async () => [
      ev({ id: "a", kind: "swap", tokenIn: CONFIG.tokenA.address, amountIn: 10n ** 19n, amountOut: 19_900_000n, blockNumber: 9n }),
      ev({ id: "b", kind: "add", recipient: "0xlp", amount0: 1n, amount1: 2n, liquidity: 1n, blockNumber: 8n }),
      ev({ id: "c", kind: "remove", recipient: "0xo", amount0: 1n, amount1: 2n, liquidity: 1n, blockNumber: 7n }),
    ]);
    const rows = await screen.findAllByTestId("feed-row");
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent("10 LBA → 19.9 LBB");
    expect(rows[1]).toHaveTextContent("Thêm LP");
    expect(rows[2]).toHaveTextContent("Rút LP");
    expect(screen.getByText("1 swap")).toBeInTheDocument();
    const lbaRow = screen.getAllByTestId("pair-row")[1]; // LBA/LBB row
    expect(within(lbaRow).getByText("10 LBA")).toBeInTheDocument(); // volume: 10 LBA sold, read from the log
    expect(screen.getByText("3 sự kiện", { exact: false })).toBeInTheDocument();
  });

  it("shows a feed error instead of silently showing an empty pool", async () => {
    renderMarket(async () => { throw new Error("RPC down"); });
    expect(await screen.findByTestId("feed-error")).toHaveTextContent("RPC down");
    expect(screen.queryByText("Pool chưa có giao dịch nào")).toBeNull();
  });
});

describe("PoolCurve", () => {
  it("draws x·y = k from the reserves and labels the current point", () => {
    render(<PoolCurve r0={100_000n * 10n ** 18n} r1={200_000n * 10n ** 6n} symbol0="LBA" symbol1="LBB" priceLabel="2" />);
    const svg = screen.getByTestId("pool-curve");
    expect(svg).toHaveAttribute("role", "img");
    expect(svg).toHaveTextContent("1 LBA ≈ 2 LBB");
    expect(svg.querySelectorAll("path").length).toBe(2); // fill + line
    expect(svg.querySelector("circle")).not.toBeNull();
    expect(svg.querySelectorAll("line")).toHaveLength(10 + 2); // grid + the two guides to the current point
  });
  it("says the pool has no liquidity instead of dividing by zero", async () => {
    render(<PoolCurve r0={0n} r1={0n} symbol0="LBA" symbol1="LBB" priceLabel="0" />);
    await waitFor(() => expect(screen.getByText("Pool chưa có thanh khoản.")).toBeInTheDocument());
    expect(screen.queryByTestId("pool-curve")).toBeNull();
  });
});
