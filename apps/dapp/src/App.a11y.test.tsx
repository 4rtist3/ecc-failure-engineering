// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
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
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={new QueryClient()}><App /></QueryClientProvider>
    </WagmiProvider>,
  );
}

const nav = (name: RegExp) => within(screen.getByRole("navigation", { name: "chế độ xem" })).getByRole("button", { name });
const product = (name: RegExp) => within(screen.getByRole("group", { name: "sản phẩm" })).getByRole("button", { name });
/** Backend answers with the config, the evidence bundle with an empty (but well-formed) run list. */
const stub = () => vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(
  url.includes("lab-runs") ? { generated_at: "t", figures: [], runs: [] } : CONFIG), { status: 200 })));

afterEach(() => {
  vi.unstubAllGlobals();
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
});

describe("App shell — landmarks, keyboard and announcements", () => {
  it("puts the skip link first and gives it a real target", () => {
    stub();
    renderApp();
    const link = screen.getByRole("link", { name: /bỏ qua điều hướng/i });
    expect(link).toHaveAttribute("href", "#main");
    expect(document.querySelector(".shell")?.firstElementChild).toBe(link); // the very first tab stop
    const main = screen.getByRole("main", { name: "nội dung chính" });
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1"); // can take the focus, but is not a tab stop itself
  });

  it("has one landmark per region and one polite live region", () => {
    stub();
    renderApp();
    expect(document.querySelectorAll("header.topnav")).toHaveLength(1); // the page banner (a card's own header is not one)
    expect(screen.getAllByRole("navigation", { name: "chế độ xem" })).toHaveLength(1);
    expect(screen.getAllByRole("main", { name: "nội dung chính" })).toHaveLength(1);
    expect(screen.getAllByRole("contentinfo")).toHaveLength(1);
    const live = screen.getByTestId("view-live");
    expect(live).toHaveAttribute("aria-live", "polite");
    expect(live).toHaveAttribute("role", "status");
    expect(live).toHaveTextContent("Đang xem: Swap.");
  });

  it("announces the new view and marks the current nav item", () => {
    stub();
    renderApp();
    fireEvent.click(nav(/^thị trường/i));
    expect(screen.getByTestId("view-live")).toHaveTextContent("Đang xem: Thị trường.");
    expect(nav(/^thị trường/i)).toHaveAttribute("aria-current", "page");
    expect(nav(/^swap/i)).not.toHaveAttribute("aria-current");
    fireEvent.click(product(/console/i)); // the other product: its own nav items, same live region
    expect(screen.getByTestId("view-live")).toHaveTextContent("Đang xem: Tổng quan.");
    expect(nav(/^tổng quan/i)).toHaveAttribute("aria-current", "page");
  });

  it("walks the view buttons with the arrow keys; Home and End jump to the ends", () => {
    stub();
    renderApp();
    const items = within(screen.getByRole("navigation", { name: "chế độ xem" })).getAllByRole("button");
    expect(items).toHaveLength(4); // the exchange's four views; the console has its own nav items
    items[0].focus();
    fireEvent.keyDown(items[0], { key: "ArrowRight" });
    expect(document.activeElement).toBe(items[1]);
    fireEvent.keyDown(items[1], { key: "ArrowLeft" });
    expect(document.activeElement).toBe(items[0]);
    fireEvent.keyDown(items[0], { key: "ArrowLeft" }); // wraps round to the last view
    expect(document.activeElement).toBe(items[3]);
    fireEvent.keyDown(items[3], { key: "ArrowRight" }); // and back to the first
    expect(document.activeElement).toBe(items[0]);
    fireEvent.keyDown(items[0], { key: "End" });
    expect(document.activeElement).toBe(items[3]);
    fireEvent.keyDown(items[3], { key: "Home" });
    expect(document.activeElement).toBe(items[0]);
  });

  it("keeps the focus on the nav button that switched the view", () => {
    stub();
    renderApp();
    const button = nav(/^thị trường/i);
    button.focus();
    fireEvent.click(button);
    expect(document.activeElement).toBe(button); // the nav stays mounted, so the focus must not jump
  });

  it("keeps the focus on the product switch, and moves it into main when the control that switched is gone", async () => {
    stub();
    renderApp();
    const toConsole = product(/console/i);
    toConsole.focus();
    fireEvent.click(toConsole);
    expect(document.activeElement).toBe(toConsole); // the switch stays mounted
    const shortcut = screen.getByRole("button", { name: /mở trang giao dịch/i }); // an in-page shortcut
    shortcut.focus();
    fireEvent.click(shortcut);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("main", { name: "nội dung chính" })));
  });

  it("mounts the theme toggle in the topbar and flips the palette", () => {
    stub();
    renderApp();
    const toggle = screen.getByTestId("theme-toggle");
    expect(toggle).toHaveAttribute("aria-pressed", "false"); // jsdom has no prefers-color-scheme → light
    fireEvent.click(toggle);
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
  });

  it("labels every cell of the overview table for the narrow layout", () => {
    stub();
    renderApp();
    fireEvent.click(product(/console/i));
    const table = screen.getByRole("table");
    expect(table.querySelector("caption")).toHaveTextContent(/bốn điểm gắn lỗi/i);
    expect(within(table).getAllByRole("columnheader")).toHaveLength(5);
    const rows = screen.getAllByTestId(/^overview-fault-/);
    expect(rows).toHaveLength(4);
    for (const row of rows) {
      const cells = Array.from(row.querySelectorAll("td"));
      expect(cells).toHaveLength(5);
      for (const td of cells) expect(td).toHaveAttribute("data-label");
    }
  });
});
