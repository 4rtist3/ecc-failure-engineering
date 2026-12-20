// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { toFunctionSelector, type Hex } from "viem";
import { WagmiProvider } from "wagmi";
import { mock } from "wagmi/connectors";
import { App } from "./App.js";
import type { OrderPoll } from "./history/useOrderPoll.js";
import { minAmountOut } from "./lib/amount.js";
import { parseConfig } from "./lib/config.js";
import { buildDomain, buildOrder, orderDigest, type SwapOrder } from "./lib/order.js";
import { SwapFlow } from "./swap/SwapFlow.js";
import { clearAllSessions, patchSession, sessionKey } from "./swap/session.js";
import { createAppConfig } from "./wagmi.js";

const h = vi.hoisted(() => ({
  /** What was handed to the envelope, i.e. the order payload + signature that get encrypted and POSTed. */
  envelopePayloads: [] as Record<string, unknown>[],
  /** When set, the wallet's answer to eth_signTypedData_v4 is held back until the test opens the gate (M06). */
  signGate: null as Promise<void> | null,
}));

// The envelope itself is covered by lib/envelope.test.ts (node env: jose needs WebCrypto). This file is about the
// session around it, so the encryption step is replaced by a recorder of exactly what would have been encrypted.
vi.mock("./lib/envelope.js", () => ({
  ENVELOPE_TYP: "ecclab-order+jwe",
  encryptOrder: async (payload: Record<string, unknown>) => {
    h.envelopePayloads.push(payload);
    return "header.key.iv.cipher.tag";
  },
}));

const ROUTER = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as const;
const CONFIG = {
  chainId: 31337, profile: "standard",
  router: ROUTER, pool: "0x0000000000000000000000000000000000000abc",
  faucet: "0x0000000000000000000000000000000000000def",
  tokenA: { address: "0x1111111111111111111111111111111111111111", symbol: "LBA", decimals: 18 },
  tokenB: { address: "0x2222222222222222222222222222222222222222", symbol: "LBB", decimals: 6 },
};
const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const;
const SIGNATURE = `0x${"11".repeat(32)}${"22".repeat(32)}1b`;
const TX = `0x${"33".repeat(32)}`;
const NONCE = 7n; // what the router answers for nonces(owner)
const BLOCK_TS = 1_700_000_000n; // the chain's latest block timestamp
const QUOTE_OUT = 2_000_000n; // 2 LBB
const AMOUNT_IN = 10n ** 18n; // 1 LBA
const MIN_OUT = minAmountOut(QUOTE_OUT, 50);
const DEADLINE = BLOCK_TS + 600n;

/** The one order this test expects to be signed — every field is pinned by the stubs below. */
const EXPECTED_ORDER = buildOrder({
  owner: OWNER, tokenIn: CONFIG.tokenA.address, tokenOut: CONFIG.tokenB.address,
  amountIn: AMOUNT_IN.toString(), minAmountOut: MIN_OUT.toString(),
  recipient: OWNER, nonce: NONCE.toString(), deadline: DEADLINE.toString(),
});
const EXPECTED_DIGEST = orderDigest(buildDomain(CONFIG.chainId, ROUTER), EXPECTED_ORDER);

interface TypedData { domain: Record<string, unknown>; message: Record<string, string>; primaryType: string }
const orderFromTypedData = (td: TypedData): SwapOrder => buildOrder({
  owner: td.message.owner, tokenIn: td.message.tokenIn, tokenOut: td.message.tokenOut,
  amountIn: td.message.amountIn, minAmountOut: td.message.minAmountOut,
  recipient: td.message.recipient, nonce: td.message.nonce, deadline: td.message.deadline,
});

let signCalls: TypedData[] = [];
let orderPosts = 0;
let orderGets = 0;
let orderStatus = "received";
let quoteUrls: string[] = [];
let openGate = () => {};

const SELECTORS = {
  nonces: toFunctionSelector("nonces(address)"),
  allowance: toFunctionSelector("allowance(address,address)"),
  balanceOf: toFunctionSelector("balanceOf(address)"),
};
const word = (v: bigint) => `0x${v.toString(16).padStart(64, "0")}`;
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A chain that answers exactly what this test pins: nonce, an allowance that covers the swap, a block timestamp. */
async function rpcResponse(req: { id?: number; method: string; params?: unknown[] }): Promise<Response> {
  const ok = (result: unknown) => json({ jsonrpc: "2.0", id: req.id ?? 1, result });
  const fail = (code: number, message: string) => json({ jsonrpc: "2.0", id: req.id ?? 1, error: { code, message } });
  switch (req.method) {
    case "eth_chainId": return ok("0x7a69");
    case "eth_accounts": return ok([OWNER]);
    case "eth_blockNumber": return ok("0x2a");
    case "eth_getBalance": return ok("0xde0b6b3a7640000");
    case "eth_getLogs": return ok([]);
    case "eth_getBlockByNumber":
      return ok({ number: "0x2a", timestamp: `0x${BLOCK_TS.toString(16)}`, hash: `0x${"44".repeat(32)}`, transactions: [] });
    case "eth_call": {
      const sel = String((req.params?.[0] as { data?: string } | undefined)?.data ?? "").slice(0, 10);
      if (sel === SELECTORS.nonces) return ok(word(NONCE));
      if (sel === SELECTORS.allowance) return ok(word(2n ** 256n - 1n));
      if (sel === SELECTORS.balanceOf) return ok(word(10n * 10n ** 18n));
      return fail(-32000, `eth_call ${sel} is not stubbed`);
    }
    case "eth_signTypedData_v4":
      signCalls.push(JSON.parse(String(req.params?.[1])) as TypedData);
      if (h.signGate) await h.signGate;
      return ok(SIGNATURE);
    default:
      return fail(-32601, `${req.method} is not served by this test`);
  }
}

/** A backend that behaves like the real one where it matters: it keys orders by the digest of what was signed. */
async function respond(url: string, init?: { method?: string; body?: unknown }): Promise<Response> {
  if (url.startsWith("http://127.0.0.1:8545")) return rpcResponse(JSON.parse(String(init?.body)));
  if (url.includes("/lab-runs")) return json({ generated_at: "t", figures: [], runs: [] });
  if (url.includes("/receiver-key")) {
    return json({ kid: "kid-test", jwk: { kty: "EC", crv: "P-256", x: "AA", y: "BB" }, validUntil: "2030-01-01T00:00:00Z" });
  }
  if (url.includes("/quote")) {
    quoteUrls.push(url);
    // 14B-64: the answer is a FUNCTION of what was asked, so a wrong-unit amountIn (or a wrong tokenIn) changes
    // amountOut → minAmountOut → the digest every test pins, instead of hiding behind a constant.
    const amountIn = BigInt(new URL(url, "http://backend").searchParams.get("amountIn") ?? "0");
    return json({ amountOut: ((QUOTE_OUT * amountIn) / AMOUNT_IN).toString(), blockNumber: "42" });
  }
  if (url.includes("/orders/0x")) {
    orderGets += 1;
    return json({
      orderHash: url.split("/orders/")[1], status: orderStatus,
      txHash: orderStatus === "confirmed" ? TX : null, reason: null, createdAt: "t",
    });
  }
  if (url.endsWith("/orders") && init?.method === "POST") {
    orderPosts += 1;
    const signed = signCalls[signCalls.length - 1];
    const digest = signed ? orderDigest(buildDomain(CONFIG.chainId, ROUTER), orderFromTypedData(signed)) : `0x${"00".repeat(32)}`;
    return json({ orderHash: digest, status: orderStatus }, 202);
  }
  if (url.includes("/wallets/")) return json({ items: [] });
  if (url.includes("/config")) return json(CONFIG);
  return json({ code: "NOT_FOUND", message: `no stub for ${url}` }, 404);
}

function renderApp() {
  const config = createAppConfig([mock({ accounts: [OWNER] })], null);
  const qc = new QueryClient();
  return render(
    <WagmiProvider config={config}>
      <QueryClientProvider client={qc}><App /></QueryClientProvider>
    </WagmiProvider>,
  );
}
const nav = (name: RegExp) => within(screen.getByRole("navigation", { name: "chế độ xem" })).getByRole("button", { name });
const signButton = () => within(screen.getByLabelText("review")).getByRole("button", { name: /ký lệnh/i });
/** The four stepper states (approve / sign / submit / receipt) exactly as the UI renders them. */
const stepperStates = () =>
  within(screen.getByLabelText("tiến trình lệnh")).getAllByRole("listitem").map((li) => li.getAttribute("data-state"));
/** Every place that shows the order hash (submit panel, history panel) must show the digest of OUR order. */
const expectOnlyOurDigest = () => {
  const shown = screen.queryAllByTestId("order-hash");
  expect(shown.length).toBeGreaterThan(0);
  for (const el of shown) expect(el).toHaveTextContent(EXPECTED_DIGEST);
};

/** Connect, quote 1 LBA and open the review panel with the on-chain allowance already read. */
async function openReview() {
  fireEvent.click(nav(/^giao dịch/i));
  fireEvent.click(screen.getByRole("button", { name: /kết nối ví/i }));
  await screen.findByTestId("product-flow");
  fireEvent.change(screen.getByLabelText("amount"), { target: { value: "1" } });
  await screen.findByTestId("quote-block");
  fireEvent.click(screen.getByRole("button", { name: /xem lại/i }));
  await screen.findByLabelText("review");
  await waitFor(() => expect(signButton()).toBeEnabled()); // never sign while the allowance is still being read
}

beforeEach(() => {
  signCalls = [];
  orderPosts = 0;
  orderGets = 0;
  orderStatus = "received";
  quoteUrls = [];
  openGate = () => {};
  h.envelopePayloads.length = 0;
  h.signGate = null;
  clearAllSessions();
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: { method?: string; body?: unknown }) => respond(url, init)));
});
afterEach(() => vi.unstubAllGlobals());

describe("App swap session (M05/M06: one signed order per session, whatever the user does in between)", () => {
  it("M05: the signed order survives leaving the trade page — no second signature, no second order, receipt still watched", async () => {
    renderApp();
    await openReview();
    fireEvent.click(signButton());
    await waitFor(() => expect(screen.queryAllByTestId("order-hash").length).toBeGreaterThan(0)); // 202 accepted
    expectOnlyOurDigest();

    // What the wallet was asked to sign is exactly the pinned order, and what was sent is exactly that payload.
    expect(signCalls).toHaveLength(1);
    const td = signCalls[0];
    expect(td.primaryType).toBe("SwapOrder");
    expect(td.domain).toMatchObject({ name: "ECCLabSwapRouter", version: "1", chainId: CONFIG.chainId });
    expect(String(td.domain.verifyingContract).toLowerCase()).toBe(ROUTER.toLowerCase()); // viem serializes it lower-cased
    expect(td.message.owner.toLowerCase()).toBe(OWNER.toLowerCase());
    expect(td.message.recipient.toLowerCase()).toBe(OWNER.toLowerCase());
    expect(td.message.tokenIn.toLowerCase()).toBe(CONFIG.tokenA.address.toLowerCase());
    expect(td.message.tokenOut.toLowerCase()).toBe(CONFIG.tokenB.address.toLowerCase());
    expect(BigInt(td.message.amountIn)).toBe(AMOUNT_IN);
    expect(BigInt(td.message.minAmountOut)).toBe(MIN_OUT);
    expect(BigInt(td.message.nonce)).toBe(NONCE);
    expect(BigInt(td.message.deadline)).toBe(DEADLINE);
    expect(h.envelopePayloads).toEqual([{
      schemaVersion: 1,
      order: {
        owner: OWNER, tokenIn: CONFIG.tokenA.address, tokenOut: CONFIG.tokenB.address,
        amountIn: AMOUNT_IN.toString(), minAmountOut: MIN_OUT.toString(),
        recipient: OWNER, nonce: NONCE.toString(), deadline: DEADLINE.toString(),
      },
      signature: SIGNATURE,
    }]);
    expect(orderPosts).toBe(1);
    expectOnlyOurDigest(); // the backend answered with OUR digest
    expect(screen.getByTestId("backend-status")).toHaveTextContent("received");
    expect(screen.getByTestId("submit-phase")).toHaveTextContent(/chưa phải swap thành công/i);

    // Leave the trade page: the session must not be lost and the order must keep being watched.
    fireEvent.click(nav(/^thị trường/i));
    expect(screen.queryByTestId("product-flow")).toBeNull();
    orderStatus = "confirmed"; // the relayer lands the swap while the user is elsewhere
    await waitFor(() => expect(screen.getByTestId("demo-progress")).toHaveTextContent("5/8"), { timeout: 6000 });
    expect(orderGets).toBeGreaterThan(1);

    // Come back: the same order is still there, locked, and nothing was signed or sent a second time.
    fireEvent.click(nav(/^giao dịch/i));
    await screen.findByTestId("product-flow");
    expectOnlyOurDigest();
    expect(screen.getByTestId("signed-snapshot")).toBeInTheDocument();
    expect(screen.getByLabelText("amount")).toBeDisabled();
    expect(screen.getByLabelText("amount")).toHaveValue("1"); // the reviewed draft, not an empty form
    expect(signCalls).toHaveLength(1);
    expect(orderPosts).toBe(1);
    expect(stepperStates()[3]).toBe("done"); // the confirmed receipt of THIS order

    // The replay probe re-sends the SAME signed order; the backend keys it by hash, so no second order exists.
    fireEvent.click(screen.getByTestId("replay-button"));
    expect(await screen.findByTestId("replay-note")).toHaveTextContent(/idempotent/i);
    expect(orderPosts).toBe(2);
    expect(signCalls).toHaveLength(1);
    expect(h.envelopePayloads[1]).toEqual(h.envelopePayloads[0]);
    expectOnlyOurDigest();
    await waitFor(() => expect(screen.getByTestId("demo-progress")).toHaveTextContent("6/8"));

    // "Lệnh mới" is the only way out: the session is cleared and the form becomes editable again.
    fireEvent.click(within(screen.getByLabelText("review")).getByRole("button", { name: /lệnh mới/i }));
    expect(screen.queryAllByTestId("order-hash")).toHaveLength(0);
    expect(screen.queryByLabelText("review")).toBeNull();
    expect(screen.getByLabelText("amount")).toBeEnabled();
    expect(screen.getByLabelText("amount")).toHaveValue("");
    // …and the receipt step must not claim the previous order's confirmation for a session that has no order.
    await waitFor(() => expect(stepperStates()[3]).toBe("todo"));
  });

  it("M06: a signature that arrives after 'Hủy' is dropped — nothing stored, nothing encrypted, nothing sent", async () => {
    renderApp();
    await openReview();
    h.signGate = new Promise<void>((resolve) => { openGate = resolve; }); // the wallet stays open
    fireEvent.click(signButton());
    await waitFor(() => expect(signCalls).toHaveLength(1)); // the request reached the wallet, the answer is pending

    fireEvent.click(within(screen.getByLabelText("review")).getByRole("button", { name: /^hủy$/i }));
    expect(screen.queryByLabelText("review")).toBeNull();
    expect(screen.getByLabelText("amount")).toBeEnabled();

    await act(async () => { openGate(); }); // the user signs AFTER having cancelled
    await act(async () => { await new Promise((r) => setTimeout(r, 30)); }); // let the late callback run
    expect(h.envelopePayloads).toHaveLength(0);
    expect(orderPosts).toBe(0);
    expect(screen.queryAllByTestId("order-hash")).toHaveLength(0);
    expect(screen.queryByLabelText("submit")).toBeNull();
    expect(screen.queryByLabelText("review")).toBeNull();
  });

  it("14B-64: /quote is asked for in BASE units of the token actually being spent", async () => {
    renderApp();
    await openReview(); // types "1" (LBA) and waits for the quote block
    expect(quoteUrls.length).toBeGreaterThan(0);
    const asked = new URL(quoteUrls[quoteUrls.length - 1], "http://backend");
    expect(asked.pathname).toBe("/quote");
    expect(asked.searchParams.get("tokenIn")?.toLowerCase()).toBe(CONFIG.tokenA.address.toLowerCase());
    expect(asked.searchParams.get("amountIn")).toBe(AMOUNT_IN.toString()); // 1 LBA = 1e18 wei, never "1"
    // The stub answers as a FUNCTION of amountIn, so the quote block can only show 2 LBB when the backend was
    // asked for exactly AMOUNT_IN — a human-unit amount would have changed minAmountOut and the pinned digest too.
    expect(screen.getByTestId("quote-out")).toHaveTextContent("2");
  });
});

describe("SwapFlow replay probe (M06/M07: every POST re-checks the wallet)", () => {
  it("a replay probe with the wallet disconnected never POSTs the signed order", async () => {
    // The session belongs to OWNER, but nothing ever connects a wallet: the replay must refuse before the POST.
    // (App would also invalidate the session on a wallet change; this pins the component's own contract.)
    const key = sessionKey(OWNER, CONFIG.chainId, ROUTER);
    patchSession(key, {
      phase: "submitted",
      orderHash: EXPECTED_DIGEST,
      backendStatus: "received",
      canReplay: true,
      replay: { state: "idle", note: null },
      signState: "signed",
      signed: { order: EXPECTED_ORDER, signature: SIGNATURE as Hex, digest: EXPECTED_DIGEST },
    });
    const poll: OrderPoll = { status: "received", txHash: null, reason: null, offline: false, stalled: false, refresh: async () => {} };
    render(
      <WagmiProvider config={createAppConfig([mock({ accounts: [OWNER] })], null)}>
        <QueryClientProvider client={new QueryClient()}>
          <SwapFlow owner={OWNER} config={parseConfig(CONFIG)} sessionKey={key} poll={poll} />
        </QueryClientProvider>
      </WagmiProvider>,
    );

    fireEvent.click(screen.getByTestId("replay-button"));
    // The envelope was built, then the wallet re-check refused: nothing reaches the backend.
    expect(await screen.findByTestId("replay-note")).toHaveTextContent(/ngắt kết nối/i);
    expect(h.envelopePayloads).toHaveLength(1);
    expect(orderPosts).toBe(0);
  });
});
