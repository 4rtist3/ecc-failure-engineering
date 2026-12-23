// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { App } from "./App.js";
import { createAppConfig } from "./wagmi.js";

const CONFIG = {
  chainId: 31337, profile: "standard",
  router: "0x5FbDB2315678afecb367f032d93F642f64180aa3", pool: "0x0000000000000000000000000000000000000abc",
  faucet: "0x0000000000000000000000000000000000000def",
  tokenA: { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
};

function renderApp() {
  const config = createAppConfig([mock({ accounts: ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"] })], null);
  const qc = new QueryClient();
  const view = render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={qc}><App /></QueryClientProvider>
    </WagmiProvider>,
  );
  return { config, ...view };
}
/** The sidebar is the primary navigation; use it so the in-page shortcuts don't make names ambiguous. */
const nav = (name: RegExp) => within(screen.getByRole("navigation", { name: "chế độ xem" })).getByRole("button", { name });
/** The exchange and the security console share one shell; this switch picks the product. */
const product = (name: RegExp) => within(screen.getByRole("group", { name: "sản phẩm" })).getByRole("button", { name });
const connectButton = () => screen.getByRole("button", { name: /^kết nối ví$/i });
const stub = (fn: (url: string) => Response) => vi.stubGlobal("fetch", vi.fn(async (url: string) => fn(url)));

afterEach(() => vi.unstubAllGlobals());

describe("App", () => {
  it("opens on the exchange: title, connect gate, and no lab vocabulary when disconnected (UI09)", async () => {
    stub(() => new Response(JSON.stringify(CONFIG), { status: 200 }));
    renderApp();
    expect(screen.getByRole("heading", { name: /Secant/i })).toBeInTheDocument();
    expect(connectButton()).toBeInTheDocument();
    expect(product(/sàn/i)).toHaveAttribute("aria-pressed", "true");
    expect(nav(/^swap/i)).toHaveAttribute("aria-current", "page");
    expect(screen.queryByTestId("product-flow")).toBeNull();
    expect(await screen.findByTestId("connect-hint")).toBeInTheDocument();
    // the fault profile is an operator concern: the exchange never prints it, the console does
    expect(screen.getByRole("main")).not.toHaveTextContent("standard");
    expect(screen.queryByTestId("topbar-profile")).toBeNull();
    fireEvent.click(product(/console/i));
    expect(await screen.findByTestId("topbar-profile")).toHaveTextContent("standard");
  });

  it("mounts pool, balances, faucet, swap and history once connected; liquidity has its own page (UI09)", async () => {
    stub(() => new Response(JSON.stringify(CONFIG), { status: 200 }));
    renderApp();
    fireEvent.click(connectButton());
    await waitFor(() => expect(screen.getByTestId("product-flow")).toBeInTheDocument());
    expect(screen.getByLabelText("amount")).toBeInTheDocument(); // SwapForm
    expect(screen.queryByLabelText("liquidity")).toBeNull(); // not on the swap page any more
    expect(screen.getByLabelText("faucet")).toBeInTheDocument();
    expect(screen.getByLabelText("balances")).toBeInTheDocument();
    expect(screen.getByLabelText("order-history")).toBeInTheDocument();
    expect(screen.getByLabelText("pool-trades")).toBeInTheDocument(); // recent trades column
    expect(screen.getByLabelText("chart")).toBeInTheDocument(); // curve column
    expect(screen.getByLabelText("order-book")).toBeInTheDocument(); // the depth ladder beside the chart (skeleton: no RPC here)
    fireEvent.click(screen.getByRole("button", { name: /thông tin pool/i })); // pool facts live in the bottom tabs
    expect(screen.getByTestId("chain-id").textContent).toMatch(/31337/);
    expect(screen.getByTestId("product-flow")).not.toHaveTextContent("standard"); // no profile on the exchange
    expect(screen.getByTestId("demo-progress")).toHaveTextContent("1/8"); // connected = step 1 done
    fireEvent.click(nav(/^pool/i));
    expect(screen.getByLabelText("liquidity")).toBeInTheDocument(); // LiquidityPanel
    expect(screen.getByLabelText("liquidity-view")).toBeInTheDocument();
    expect(screen.queryByTestId("product-flow")).toBeNull();
  });

  it("M07: gates the product flow on the WALLET's chain, not on the config's last-used chain", async () => {
    stub(() => new Response(JSON.stringify(CONFIG), { status: 200 }));
    const { config } = renderApp();
    fireEvent.click(connectButton());
    await waitFor(() => expect(screen.getByTestId("product-flow")).toBeInTheDocument());
    // The wallet moves to a chain this app does not serve. `useChainId()` would still answer 31337 (it only ever
    // reports a CONFIGURED chain), so the gate has to read the connection's chain.
    await act(async () => { config.connectors[0].onChainChanged("1"); });
    expect(await screen.findByTestId("wrong-network")).toHaveTextContent(/chain 1\b/);
    expect(screen.queryByTestId("product-flow")).toBeNull();
    await act(async () => { config.connectors[0].onChainChanged("31337"); });
    await waitFor(() => expect(screen.getByTestId("product-flow")).toBeInTheDocument());
    expect(screen.queryByTestId("wrong-network")).toBeNull();
  });

  it("has a market page readable without a wallet, and a history page behind the wallet", async () => {
    stub(() => new Response(JSON.stringify(CONFIG), { status: 200 }));
    renderApp();
    fireEvent.click(nav(/^thị trường/i));
    expect(await screen.findByTestId("market-ticker")).toHaveTextContent("LBA/LBB"); // chain reads need no wallet
    expect(screen.getByTestId("pair-ticker")).toBeInTheDocument(); // the status bar at the bottom
    expect(screen.getByText("Bảng báo giá")).toBeInTheDocument();
    expect(screen.getByText("Hoạt động pool")).toBeInTheDocument();
    fireEvent.click(nav(/^lịch sử/i));
    expect(screen.getByText("Kết nối ví để xem trang này")).toBeInTheDocument();
    fireEvent.click(connectButton());
    expect(await screen.findByText("Vòng đời một lệnh")).toBeInTheDocument();
    expect(screen.getAllByLabelText("order-history")).toHaveLength(1);
  });

  it("opens the demo script drawer from the topbar; it navigates and tracks the session", async () => {
    stub((url) => new Response(JSON.stringify(url.includes("lab-runs")
      ? { generated_at: "t", figures: [], runs: [
        { run_id: "D-1", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", attack_succeeded: true },
        { run_id: "D-2", track: "D", profile: "cycle", status: "completed", outcome: "fixed_verified" },
      ] }
      : CONFIG), { status: 200 }));
    renderApp();
    fireEvent.click(product(/console/i));
    await screen.findByTestId("nav-lab-count"); // evidence bundle loaded → the last two steps are already proven
    expect(screen.getByLabelText("demo-card")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("demo-open"));
    const drawer = screen.getByTestId("demo-drawer");
    expect(drawer).toHaveTextContent("2/8");
    expect(screen.getByTestId("demo-narrator")).toHaveTextContent("sàn swap Web3");
    // the last two steps are done by the evidence bundle alone
    fireEvent.click(screen.getByTestId("demo-step-fixed"));
    expect(screen.getByTestId("demo-step-fixed")).toHaveAttribute("data-state", "done");
    expect(screen.getByTestId("demo-progress-drawer")).toHaveTextContent("2/8");
    fireEvent.click(screen.getByRole("button", { name: /đến trang/i }));
    expect(screen.queryByTestId("demo-drawer")).toBeNull();
    expect(within(screen.getByRole("navigation", { name: "chế độ xem" })).getByRole("button", { name: /kết quả kiểm thử/i })).toHaveAttribute("aria-current", "page");
    expect(screen.getByTestId("demo-progress")).toHaveTextContent("2/8"); // opening the lab alone proves nothing
    fireEvent.click(connectButton());
    await waitFor(() => expect(screen.getByTestId("demo-progress")).toHaveTextContent("3/8")); // + connected
    fireEvent.click(screen.getByTestId("demo-open"));
    fireEvent.click(screen.getByRole("button", { name: /bắt đầu lại/i }));
    expect(screen.getByTestId("demo-progress-drawer")).toHaveTextContent("0/8");
    expect(screen.getByTestId("demo-step-connect")).toHaveAttribute("data-state", "todo");
  });

  it("shows a backend error with retry instead of a half-working form", async () => {
    stub(() => new Response("", { status: 503 }));
    renderApp();
    expect(await screen.findByTestId("config-error")).toHaveTextContent("503");
    fireEvent.click(screen.getByRole("button", { name: /thử lại/i }));
    expect(await screen.findByTestId("config-error")).toBeInTheDocument();
    expect(screen.queryByTestId("product-flow")).toBeNull();
  });

  it("rejects a manifest without faucet instead of mounting the flow", async () => {
    stub(() => new Response(JSON.stringify({ ...CONFIG, faucet: undefined }), { status: 200 }));
    renderApp();
    expect(await screen.findByTestId("config-error")).toHaveTextContent(/không hợp lệ/);
  });

  it("opens the read-only test results in the console", async () => {
    stub((url) => new Response(JSON.stringify(url.includes("lab-runs")
      ? { generated_at: "t", figures: [], runs: [{ run_id: "D-1", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", sample_count: 1 }] }
      : CONFIG), { status: 200 }));
    renderApp();
    fireEvent.click(product(/console/i));
    fireEvent.click(nav(/kết quả kiểm thử/i));
    expect(await screen.findAllByTestId("lab-row")).toHaveLength(1);
    expect(screen.queryByTestId("product-flow")).toBeNull();
  });

  it("the console overview shows the loop with the real verdicts (no write control)", async () => {
    stub((url) => new Response(JSON.stringify(url.includes("lab-runs")
      ? { generated_at: "t", figures: [], runs: [
        { run_id: "D-1", track: "D", profile: "D_missing_validation", status: "completed", outcome: "recovered", attack_succeeded: true },
        { run_id: "D-2", track: "D", profile: "fixed", status: "completed", outcome: "blocked", attack_succeeded: false },
        { run_id: "D-3", track: "D", profile: "cycle", status: "completed", outcome: "fixed_verified" },
        { run_id: "E-1", track: "E", profile: "cycle", status: "completed", outcome: "not_fixed" },
      ] }
      : CONFIG), { status: 200 }));
    renderApp();
    fireEvent.click(product(/console/i));
    expect(screen.getByRole("heading", { name: /hệ thống có sẵn lỗi/i })).toBeInTheDocument();
    expect(await screen.findByTestId("overview-verdict-D")).toHaveTextContent("fixed_verified");
    expect(screen.getByTestId("overview-verdict-E")).toHaveTextContent("not_fixed");
    expect(screen.getByTestId("overview-verdict-F")).toHaveTextContent("chưa có vòng lặp");
    expect(screen.getByTestId("overview-loop")).toHaveTextContent("1 run xuyên qua");
    expect(screen.getByTestId("overview-loop")).toHaveTextContent("1 / 2 vòng lặp");
    expect(screen.getByTestId("overview-profile")).toHaveTextContent("standard");
    expect(screen.getByTestId("nav-lab-count")).toHaveTextContent("4");
    expect(screen.queryByTestId("product-flow")).toBeNull(); // overview never mounts the product flow
    // the nav is the only navigation; each item is a button that switches the view
    fireEvent.click(nav(/kết quả kiểm thử/i));
    expect(await screen.findAllByTestId("lab-row")).toHaveLength(4);
  });
});
