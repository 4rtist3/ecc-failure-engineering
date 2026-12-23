import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useAccount, useBalance, useConnect, useDisconnect, useReadContract, useSwitchChain } from "wagmi";
import { BACKEND_URL, LAB_RUNS_URL, labChain } from "./chain.js";
import { erc20Abi } from "./abis.js";
import { ConfigError, fetchConfig, isFaultProfile, type AppConfig } from "./lib/config.js";
import { ConnectPanel } from "./wallet/ConnectPanel.js";
import { TokenBalances } from "./wallet/TokenBalances.js";
import { Faucet } from "./wallet/Faucet.js";
import { PoolPanel } from "./pool/PoolPanel.js";
import { SwapFlow } from "./swap/SwapFlow.js";
import { resetSession, sessionKey, useSwapSession } from "./swap/session.js";
import { LoginButton } from "./auth/LoginButton.js";
import { logout } from "./auth/useSession.js";
import { OrderHistory } from "./history/OrderHistory.js";
import { HistoryPage } from "./history/HistoryPage.js";
import { useOrderPoll } from "./history/useOrderPoll.js";
import { LiquidityPage } from "./liquidity/LiquidityPage.js";
import { Markets } from "./market/Markets.js";
import { TradeTerminal } from "./trade/TradeTerminal.js";
import { fmtPrice, usePair } from "./market/pair.js";
import { LabResults } from "./lab/LabResults.js";
import { useLabBundle } from "./lab/useLabBundle.js";
import { Card, Dot, Empty, Icon, Skeleton, Spinner, TokenIcon, type IconName } from "./ui.js";
import { Overview, type ConfigState, type View } from "./overview/Overview.js";
import { DemoGuide, DemoGuideButton } from "./demo/DemoGuide.js";
import { INITIAL_DEMO, evidenceFlags, markDone, type DemoState } from "./demo/demoScenario.js";
import { ThemeToggle } from "./theme/ThemeToggle.js";

export type Product = "exchange" | "console";

export const VIEWS: { id: View; label: string; hint: string; icon: IconName; product: Product }[] = [
  { id: "swap", label: "Swap", hint: "Đổi token, theo dõi lệnh vừa gửi", icon: "swap", product: "exchange" },
  { id: "market", label: "Thị trường", hint: "Giá, đường cong pool, quote và hoạt động pool", icon: "layers", product: "exchange" },
  { id: "liquidity", label: "Pool", hint: "Vị thế thanh khoản, thêm hoặc rút", icon: "droplet", product: "exchange" },
  { id: "history", label: "Lịch sử", hint: "Vòng đời và danh sách lệnh của ví", icon: "clock", product: "exchange" },
  { id: "overview", label: "Tổng quan", hint: "Vòng kiểm chứng, điểm gắn lỗi và cách vận hành", icon: "home", product: "console" },
  { id: "lab", label: "Kết quả kiểm thử", hint: "Cùng một tấn công trước và sau khi vá", icon: "flask", product: "console" },
];

export const productOf = (v: View): Product => VIEWS.find((x) => x.id === v)?.product ?? "exchange";

/** Two products under one roof. The exchange (swap, market, pool, history) reads like any DEX: no lab vocabulary.
 *  The security console (overview, test results) is where the fault profiles, attacks and evidence live, read
 *  only. A switch in the top bar picks the product; a status bar at the bottom carries the pair price and the
 *  environment. There is no control for switching the fault profile; the demo drawer only navigates. */
export function App() {
  const { address, chainId, isConnected } = useAccount();
  const { connect, connectors } = useConnect();
  const { disconnect } = useDisconnect();
  const switching = useSwitchChain();
  useEffect(() => { logout(); }, [address]); // a session belongs to one wallet address
  const eth = useBalance({ address, query: { enabled: !!address } });
  const [config, setConfig] = useState<ConfigState>({ kind: "loading" });
  const [view, setView] = useState<View>("swap");
  const lastView = useRef<Record<Product, View>>({ exchange: "swap", console: "overview" });
  const [accepted, setAccepted] = useState(0);
  const [demoOpen, setDemoOpen] = useState(false);
  const [demo, setDemo] = useState<DemoState>(INITIAL_DEMO);
  const lab = useLabBundle(LAB_RUNS_URL);
  const navRef = useRef<HTMLElement>(null);
  const switchRef = useRef<HTMLDivElement>(null);
  const mainRef = useRef<HTMLElement>(null);
  const firstView = useRef(true);

  const cfg = config.kind === "ready" ? config.config : null;
  const tokenAAddress = cfg?.tokenA.address;
  const balA = useReadContract({ address: tokenAAddress, abi: erc20Abi, functionName: "balanceOf", args: address ? [address] : undefined, query: { enabled: !!address && !!tokenAAddress } });

  // The swap session lives above the view switch (M05) and the poller runs here, so leaving the trade page
  // neither loses the signed order nor stops watching it. The key carries owner+chain+router: changing any of
  // them resets the previous session, which invalidates whatever is still in flight for it (M06).
  const key = address && cfg && chainId ? sessionKey(address, chainId, cfg.router) : null;
  const session = useSwapSession(key);
  const prevKey = useRef<string | null>(null);
  useEffect(() => {
    if (prevKey.current && prevKey.current !== key) resetSession(prevKey.current);
    prevKey.current = key;
  }, [key]);
  const poll = useOrderPoll(session.orderHash, BACKEND_URL, { initialStatus: session.backendStatus });

  const loadConfig = useCallback(async (signal?: AbortSignal) => {
    setConfig({ kind: "loading" });
    try {
      setConfig({ kind: "ready", config: await fetchConfig(BACKEND_URL, signal) });
    } catch (e) {
      if (signal?.aborted) return;
      setConfig({ kind: "error", message: e instanceof ConfigError ? e.message : `Không kết nối được backend tại ${BACKEND_URL}` });
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    void loadConfig(ctrl.signal);
    return () => ctrl.abort();
  }, [loadConfig]);

  // --- demo progress: every flag is derived from what really happened, never set by a button on the page ---
  useEffect(() => { if (isConnected && address && chainId === labChain.id) setDemo((d) => (d.connected ? d : { ...d, connected: true })); }, [isConnected, address, chainId]);
  useEffect(() => { if (typeof balA.data === "bigint" && balA.data > 0n) setDemo((d) => (d.funded ? d : { ...d, funded: true })); }, [balA.data]);
  // The receipt may land while the user is on another view: the poller is here, so `confirmed` is not lost.
  useEffect(() => { if (session.orderHash && poll.status === "confirmed") setDemo((d) => (d.confirmed ? d : { ...d, confirmed: true })); }, [session.orderHash, poll.status]);
  useEffect(() => {
    if (lab.kind !== "ready") return;
    const ev = evidenceFlags(lab.data.runs);
    setDemo((d) => (d.attackShown === ev.attackShown && d.fixedShown === ev.fixedShown ? d : { ...d, ...ev }));
  }, [lab]);
  useEffect(() => { if (view === "lab") setDemo((d) => (d.labSeen ? d : { ...d, labSeen: true })); }, [view]);

  const onFunded = useCallback(() => setDemo((d) => (d.funded ? d : { ...d, funded: true })), []);
  const onQuoted = useCallback(() => setDemo((d) => (d.quoted ? d : { ...d, quoted: true })), []);
  const onAccepted = useCallback(() => { setAccepted((n) => n + 1); setDemo((d) => ({ ...d, submitted: true })); }, []);
  const onReplayed = useCallback(() => setDemo((d) => (d.replayed ? d : { ...d, replayed: true })), []);
  const navigate = useCallback((v: View) => { lastView.current[productOf(v)] = v; setView(v); }, []);
  const closeDemo = useCallback(() => setDemoOpen(false), []);
  const onMarkDone = useCallback((id: string) => setDemo((d) => markDone(d, id)), []);

  // Switching views must never drop the keyboard focus. The nav keeps it (it stays mounted); whatever else
  // triggered the switch — an in-page shortcut, a button inside the demo drawer — is gone from the DOM, so the
  // main region takes it and the next Tab starts inside the new view.
  useEffect(() => {
    if (firstView.current) { firstView.current = false; return; }
    const active = document.activeElement;
    const kept = !!active && (navRef.current?.contains(active) || switchRef.current?.contains(active));
    if (!active || active === document.body || !kept) mainRef.current?.focus({ preventScroll: true });
    document.documentElement.scrollTop = 0; // a new page starts at its top, as on any multi-page site
  }, [view]);

  /** Arrow keys walk the view buttons (Home/End jump to the ends); Tab still reaches every one of them. */
  const onNavKey = (e: KeyboardEvent<HTMLElement>) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    const items = Array.from(navRef.current?.querySelectorAll<HTMLButtonElement>("button.nav-item") ?? []);
    if (items.length === 0) return;
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === "Home" ? 0
      : e.key === "End" ? items.length - 1
      : e.key === "ArrowRight" ? (at < 0 ? 0 : (at + 1) % items.length)
      : (at <= 0 ? items.length - 1 : at - 1);
    e.preventDefault();
    items[next]?.focus();
  };
  const currentView = VIEWS.find((v) => v.id === view);
  const product = productOf(view);
  const views = VIEWS.filter((v) => v.product === product);

  // M07: the gate reads the WALLET's chain (useAccount), never the config's last-used chain, and it must match
  // both the chain the app supports and the chain the backend config serves (the domain is signed with cfg.chainId).
  const wrongNetwork = isConnected && (chainId !== labChain.id || (cfg !== null && chainId !== cfg.chainId));
  const ready = !!(isConnected && address && chainId === labChain.id && cfg && chainId === cfg.chainId);
  const backendDot = config.kind === "ready" ? "ok" : config.kind === "error" ? "bad" : "pending";
  const retry = () => void loadConfig();

  return (
    <div className="shell" data-product={product} data-view={view}>
      <a className="skip-link" href="#main">Bỏ qua điều hướng, tới nội dung chính</a>
      <header className="topnav">
        <div className="brand">
          <BrandMark />
          <h1>Secant</h1>
          {product === "console" && <span className="brand-tag">Console</span>}
        </div>
        <div className="product-switch" role="group" aria-label="sản phẩm" ref={switchRef}>
          <button type="button" aria-pressed={product === "exchange"} onClick={() => navigate(lastView.current.exchange)}>
            <Icon name="swap" size={14} /> Sàn
          </button>
          <button type="button" aria-pressed={product === "console"} onClick={() => navigate(lastView.current.console)}>
            <Icon name="shield" size={14} /> Console
          </button>
        </div>
        <nav className="nav" aria-label="chế độ xem" ref={navRef} onKeyDown={onNavKey}>
          {views.map((v) => (
            <button type="button" key={v.id} className={`nav-item${view === v.id ? " active" : ""}`} title={v.hint}
                    aria-current={view === v.id ? "page" : undefined} onClick={() => navigate(v.id)}>
              <Icon name={v.icon} size={16} />
              <span>{v.label}</span>
              {v.id === "lab" && lab.kind === "ready" && <span className="nav-count" data-testid="nav-lab-count">{lab.data.runs.length}</span>}
            </button>
          ))}
        </nav>
        <div className="nav-right">
          <span className="net-chip" title={`${labChain.name}, chainId ${labChain.id}`}><Dot tone={wrongNetwork ? "bad" : "ok"} /> Anvil</span>
          <ThemeToggle />
          <ConnectPanel
            compact demo={connectors[0]?.type === "mock"} address={address} chainId={isConnected ? chainId : undefined} expectedChainId={labChain.id}
            balance={eth.data ? eth.data.formatted : undefined}
            onConnect={() => connect({ connector: connectors[0] })} onDisconnect={() => disconnect()}
          />
        </div>
      </header>

      {product === "console" && <ConsoleBand view={view} cfg={cfg} backendDot={backendDot} runs={lab.kind === "ready" ? lab.data.runs.length : null} />}

      <div className="body">
        <main className="main" id="main" ref={mainRef} tabIndex={-1} aria-label="nội dung chính">
          {/* One polite live region for the whole shell: the view switch is announced here, so a screen reader
              user knows the page changed without having to go looking for it. */}
          <p className="visually-hidden" role="status" aria-live="polite" data-testid="view-live">
            {currentView ? `Đang xem: ${currentView.label}. ${currentView.hint}.` : ""}
          </p>
          {view === "overview" && (
            <Overview config={config} lab={lab} onNavigate={navigate} onRetry={retry} demo={demo} onOpenDemo={() => setDemoOpen(true)} />
          )}

          {config.kind === "error" && product === "exchange" && (
            <section className="card" aria-label="config-error-card">
              <h2><Icon name="alert" size={16} /> Không kết nối được máy chủ giao dịch</h2>
              <p className="alert" role="alert" data-testid="config-error">{config.message}</p>
              <p className="muted">Kiểm tra API ở <code className="mono">{BACKEND_URL}</code> rồi thử lại. Console vẫn mở được vì đọc dữ liệu tĩnh.</p>
              <button type="button" className="btn" onClick={retry}><Icon name="refresh" size={14} /> Thử lại</button>
            </section>
          )}
          {wrongNetwork && product === "exchange" && (
            <p className="alert" role="alert" data-testid="wrong-network">Ví đang ở chain {chainId}. Chuyển sang chain {labChain.id} để ký lệnh.{" "}
              <button type="button" className="btn btn-sm" disabled={switching.isPending} onClick={() => switching.switchChain({ chainId: labChain.id })}>Chuyển mạng</button>
              {switching.error && <span className="small"> Ví chưa chuyển được mạng. Thêm mạng thủ công với RPC {labChain.rpcUrls.default.http[0]}.</span>}
            </p>
          )}
          {config.kind === "loading" && product === "exchange" && (
            <Card testid="config-loading">
              <div className="stack" style={{ gap: ".6rem" }}>
                <Spinner label="Đang kết nối máy chủ giao dịch" />
                <Skeleton w="40%" />
                <Skeleton />
                <Skeleton w="70%" />
              </div>
            </Card>
          )}

          {view === "swap" && cfg && (
            <section aria-label="swap-view">
              <TradeTerminal
                config={cfg}
                ready={ready}
                order={ready && address && key ? (
                  <div className="stack t-order-stack">
                    <SwapFlow owner={address} config={cfg} sessionKey={key} poll={poll} onAccepted={onAccepted} onQuoted={onQuoted} onReplayed={onReplayed} />
                    <Card title="Tài sản" className="assets-card">
                      <TokenBalances embedded owner={address} router={cfg.router} tokens={[cfg.tokenA, cfg.tokenB]} />
                      <Faucet embedded faucet={cfg.faucet} owner={address} tokens={[cfg.tokenA, cfg.tokenB]} onDripped={onFunded} />
                    </Card>
                  </div>
                ) : (
                  <ConnectOrderPanel cfg={cfg} wrongNetwork={wrongNetwork} onConnect={() => connect({ connector: connectors[0] })} />
                )}
                orders={ready && address ? (
                  <div className="stack">
                    <LoginButton baseUrl={BACKEND_URL} address={address} />
                    <OrderHistory owner={address} baseUrl={BACKEND_URL} refreshKey={accepted} />
                  </div>
                ) : (
                  <Empty icon="lock" title="Kết nối ví để xem lệnh của bạn">Lệnh, trạng thái và giao dịch của ví hiện ở đây.</Empty>
                )}
                pool={<PoolPanel pool={cfg.pool} tokens={[cfg.tokenA, cfg.tokenB]} chainId={cfg.chainId} profile={cfg.profile} />}
              />
            </section>
          )}

          {view === "market" && (cfg && !wrongNetwork ? <Markets config={cfg} onSwap={() => navigate("swap")} /> : config.kind === "ready" ? <NeedWallet /> : null)}
          {view === "liquidity" && (ready && cfg && address ? <LiquidityPage owner={address} config={cfg} /> : config.kind === "ready" ? <NeedWallet /> : null)}
          {view === "history" && (ready && cfg && address ? <><LoginButton baseUrl={BACKEND_URL} address={address} /><HistoryPage owner={address} baseUrl={BACKEND_URL} refreshKey={accepted} /></> : config.kind === "ready" ? <NeedWallet /> : null)}

          {view === "lab" && <LabResults />}
        </main>
      </div>

      <StatusBar cfg={cfg} backendDot={backendDot} />
      <div className="demo-fab"><DemoGuideButton state={demo} open={demoOpen} onOpen={() => setDemoOpen(true)} /></div>

      <DemoGuide state={demo} open={demoOpen} onClose={closeDemo}
                 onNavigate={navigate} onMarkDone={onMarkDone} onRestart={() => setDemo(INITIAL_DEMO)} />
    </div>
  );
}

/** The secant: a line cutting the curve in two points (point addition, and the pool's x·y=k curve). */
function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" strokeLinecap="round">
        <path d="M4 3.5c1 8.5 4.5 13.2 16.5 16" stroke="currentColor" strokeWidth="2" />
        <path className="secant" d="M2.5 9.2 21.5 15" strokeWidth="2" />
        <circle cx="5.3" cy="10" r="1.9" fill="currentColor" />
        <circle cx="16.4" cy="13.4" r="1.9" fill="currentColor" />
      </svg>
    </span>
  );
}

/** The console's header band: which page, and the environment the evidence was produced against. */
function ConsoleBand({ view, cfg, backendDot, runs }: { view: View; cfg: AppConfig | null; backendDot: "ok" | "bad" | "pending"; runs: number | null }) {
  const title = view === "lab" ? "Kết quả kiểm thử" : "Tổng quan bảo mật";
  const sub = view === "lab"
    ? "Mỗi lần chạy bật đúng một lỗi; cùng tấn công được chạy lại trên bản vá. Chỉ đọc."
    : "Bốn lỗi ECC cài có chủ đích, mỗi lỗi được chứng minh bằng một vòng: tấn công, vá, tấn công lại.";
  return (
    <div className="console-band">
      <div className="console-band-inner">
        <div>
          <h2>{title}</h2>
          <p>{sub}</p>
        </div>
        <dl className="console-facts">
          <div><dt>API</dt><dd data-testid="backend-pill"><Dot tone={backendDot} /> {backendDot === "ok" ? "Hoạt động" : backendDot === "bad" ? "Mất kết nối" : "Đang kiểm tra"}</dd></div>
          <div><dt>Mạng</dt><dd>Anvil {labChain.id}</dd></div>
          <div><dt>Cấu hình đang chạy</dt><dd data-testid="topbar-profile" className={cfg ? `profile-band-${isFaultProfile(cfg.profile) ? "fault" : "ok"}` : undefined}>{cfg ? cfg.profile : "—"}</dd></div>
          <div><dt>Bằng chứng</dt><dd>{runs === null ? "—" : `${runs} lần chạy`}</dd></div>
        </dl>
      </div>
    </div>
  );
}

/** Fixed bottom strip, as on a trading terminal: pair price, API and network health, and the disclaimer. */
function StatusBar({ cfg, backendDot }: { cfg: AppConfig | null; backendDot: "ok" | "bad" | "pending" }) {
  return (
    <footer className="statusbar" aria-label="trạng thái hệ thống">
      {cfg && <PairTicker cfg={cfg} />}
      <span><Dot tone={backendDot} /> API {backendDot === "ok" ? "hoạt động" : backendDot === "bad" ? "mất kết nối" : "đang kiểm tra"}</span>
      <span><Dot tone="ok" /> Anvil {labChain.id}</span>
      <span className="statusbar-note">Token thử nghiệm trên mạng cục bộ, không có giá trị thật.</span>
    </footer>
  );
}

function PairTicker({ cfg }: { cfg: AppConfig }) {
  const p = usePair(cfg);
  return (
    <span className="pair-ticker" data-testid="pair-ticker">
      <b>{p.a.symbol}/{p.b.symbol}</b>
      <span className={`mono ${p.price ? "up" : ""}`}>{p.price ? fmtPrice(p.price) : "…"}</span>
      <span className="muted">{p.b.symbol}</span>
    </span>
  );
}

/** Stands in for the order form until a wallet on the right chain is connected, as an exchange shows
 *  "log in to trade" in place of its order panel: the same shape, nothing that could be submitted. */
function ConnectOrderPanel({ cfg, wrongNetwork, onConnect }: { cfg: AppConfig; wrongNetwork: boolean; onConnect: () => void }) {
  const [side, setSide] = useState<"buy" | "sell">("buy");
  const base = cfg.tokenA.symbol, quote = cfg.tokenB.symbol;
  return (
    <section className="tpanel order-panel" aria-label="order-panel">
      <div className="side-tabs" role="group" aria-label="chiều lệnh">
        <button type="button" className="buy" aria-pressed={side === "buy"} onClick={() => setSide("buy")}>Mua {base}</button>
        <button type="button" className="sell" aria-pressed={side === "sell"} onClick={() => setSide("sell")}>Bán {base}</button>
      </div>
      <div className="tpanel-body stack">
        <div className="token-card is-static">
          <div className="tc-head"><span>Bạn trả</span></div>
          <div className="tc-body"><span className="est pending">0.0</span><span className="token-tag"><TokenIcon symbol={side === "buy" ? quote : base} size={18} /> {side === "buy" ? quote : base}</span></div>
        </div>
        <div className="token-card is-static">
          <div className="tc-head"><span>Bạn nhận</span></div>
          <div className="tc-body"><span className="est pending">0.0</span><span className="token-tag"><TokenIcon symbol={side === "buy" ? base : quote} size={18} /> {side === "buy" ? base : quote}</span></div>
        </div>
        {wrongNetwork
          ? <p className="alert" role="alert">Ví đang ở mạng khác. Chuyển sang Anvil (chain {labChain.id}) để giao dịch.</p>
          : <button type="button" className={`btn btn-lg ${side === "buy" ? "btn-buy" : "btn-sell"}`} onClick={onConnect}>Kết nối ví để {side === "buy" ? "mua" : "bán"}</button>}
        <p className="swap-preview-note" data-testid="connect-hint">Phí gas do relayer trả. Bạn chỉ ký lệnh trong ví.</p>
      </div>
    </section>
  );
}

/** Pool and history need a wallet on the right chain; say so instead of rendering half a page. */
function NeedWallet() {
  return (
    <Card>
      <div className="empty">
        <span className="empty-icon"><Icon name="lock" size={22} /></span>
        <b>Kết nối ví để xem trang này</b>
        <div className="small">Vị thế pool và lịch sử lệnh gắn với địa chỉ ví. Bấm Kết nối ví ở góc trên bên phải.</div>
      </div>
    </Card>
  );
}
