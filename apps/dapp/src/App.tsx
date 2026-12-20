import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { useAccount, useBalance, useConnect, useDisconnect, useReadContract } from "wagmi";
import { BACKEND_URL, LAB_RUNS_URL, labChain } from "./chain.js";
import { erc20Abi } from "./abis.js";
import { ConfigError, fetchConfig, type AppConfig } from "./lib/config.js";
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
import { ChartCard } from "./market/ChartCard.js";
import { PoolTrades } from "./market/PoolTrades.js";
import { fmtPrice, usePair } from "./market/pair.js";
import { LabResults } from "./lab/LabResults.js";
import { useLabBundle } from "./lab/useLabBundle.js";
import { Card, Dot, Icon, Skeleton, Spinner, type IconName } from "./ui.js";
import { Overview, type ConfigState, type View } from "./overview/Overview.js";
import { DemoGuide, DemoGuideButton } from "./demo/DemoGuide.js";
import { INITIAL_DEMO, evidenceFlags, markDone, type DemoState } from "./demo/demoScenario.js";
import { ThemeToggle } from "./theme/ThemeToggle.js";

export const VIEWS: { id: View; label: string; hint: string; icon: IconName }[] = [
  { id: "overview", label: "Tổng quan", hint: "Vòng lặp đề bài, kiến trúc, hướng dẫn", icon: "home" },
  { id: "market", label: "Thị trường", hint: "Giá, đường cong pool, quote on-chain, log pool", icon: "layers" },
  { id: "swap", label: "Giao dịch", hint: "Quote, approve, ký EIP-712, gửi lệnh", icon: "swap" },
  { id: "liquidity", label: "Thanh khoản", hint: "Vị thế LP, thêm / rút thanh khoản", icon: "droplet" },
  { id: "history", label: "Lịch sử lệnh", hint: "Vòng đời lệnh và danh sách lệnh của ví", icon: "clock" },
  { id: "lab", label: "Kết quả lab (chỉ đọc)", hint: "Tấn công trước / sau khi đổi parameter", icon: "flask" },
];

/** DApp shell in the shape of a real exchange: a top navigation bar, a ticker strip, then one of the views.
 *  The exchange has four product pages (market, trade, liquidity, history) plus the read-only evidence view
 *  and the overview. There is no control for switching the fault profile; the demo drawer only navigates. */
export function App() {
  const { address, chainId, isConnected } = useAccount();
  const { connect, connectors } = useConnect();
  const { disconnect } = useDisconnect();
  useEffect(() => { logout(); }, [address]); // a session belongs to one wallet address
  const eth = useBalance({ address, query: { enabled: !!address } });
  const [config, setConfig] = useState<ConfigState>({ kind: "loading" });
  const [view, setView] = useState<View>("overview");
  const [accepted, setAccepted] = useState(0);
  const [demoOpen, setDemoOpen] = useState(false);
  const [demo, setDemo] = useState<DemoState>(INITIAL_DEMO);
  const lab = useLabBundle(LAB_RUNS_URL);
  const navRef = useRef<HTMLElement>(null);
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
  const navigate = useCallback((v: View) => setView(v), []);
  const closeDemo = useCallback(() => setDemoOpen(false), []);
  const onMarkDone = useCallback((id: string) => setDemo((d) => markDone(d, id)), []);

  // Switching views must never drop the keyboard focus. The nav keeps it (it stays mounted); whatever else
  // triggered the switch — an in-page shortcut, a button inside the demo drawer — is gone from the DOM, so the
  // main region takes it and the next Tab starts inside the new view.
  useEffect(() => {
    if (firstView.current) { firstView.current = false; return; }
    const active = document.activeElement;
    if (!active || active === document.body || !navRef.current?.contains(active)) mainRef.current?.focus();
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

  // M07: the gate reads the WALLET's chain (useAccount), never the config's last-used chain, and it must match
  // both the chain the app supports and the chain the backend config serves (the domain is signed with cfg.chainId).
  const wrongNetwork = isConnected && (chainId !== labChain.id || (cfg !== null && chainId !== cfg.chainId));
  const ready = !!(isConnected && address && chainId === labChain.id && cfg && chainId === cfg.chainId);
  const backendDot = config.kind === "ready" ? "ok" : config.kind === "error" ? "bad" : "pending";
  const retry = () => void loadConfig();

  return (
    <div className="shell">
      <a className="skip-link" href="#main">Bỏ qua điều hướng, tới nội dung chính</a>
      <header className="topnav">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true"><Icon name="zap" size={20} /></span>
          <div>
            <h1>ECC Lab Swap</h1>
            <p>Topic 14 · lab mật mã ứng dụng</p>
          </div>
        </div>
        <nav className="nav" aria-label="chế độ xem" ref={navRef} onKeyDown={onNavKey}>
          {VIEWS.map((v) => (
            <button type="button" key={v.id} className={`nav-item${view === v.id ? " active" : ""}`} title={v.hint}
                    aria-current={view === v.id ? "page" : undefined} onClick={() => setView(v.id)}>
              <Icon name={v.icon} size={16} />
              <span>{v.label}</span>
              {v.id === "lab" && lab.kind === "ready" && <span className="nav-count" data-testid="nav-lab-count">{lab.data.runs.length}</span>}
            </button>
          ))}
        </nav>
        <div className="nav-right">
          <ThemeToggle />
          <DemoGuideButton state={demo} open={demoOpen} onOpen={() => setDemoOpen(true)} />
          <ConnectPanel
            compact address={address} chainId={isConnected ? chainId : undefined} expectedChainId={labChain.id}
            balance={eth.data ? eth.data.formatted : undefined}
            onConnect={() => connect({ connector: connectors[0] })} onDisconnect={() => disconnect()}
          />
        </div>
      </header>

      <TickerBar cfg={cfg} backendDot={backendDot} profile={cfg?.profile} />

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

          {config.kind === "error" && view !== "overview" && (
            <section className="card" aria-label="config-error-card">
              <h2><Icon name="alert" size={16} /> Chưa kết nối được backend</h2>
              <p className="alert" role="alert" data-testid="config-error">{config.message}</p>
              <p className="muted">Chạy backend ở <code className="mono">{BACKEND_URL}</code> (xem scripts/backend/smoke.sh), rồi thử lại. Trang Tổng quan và tab Kết quả lab đọc dữ liệu tĩnh nên không cần backend.</p>
              <button type="button" className="btn" onClick={retry}><Icon name="refresh" size={14} /> Thử lại</button>
            </section>
          )}
          {wrongNetwork && view !== "overview" && (
            <p className="alert" role="alert" data-testid="wrong-network">Ví đang ở chain {chainId}. Chuyển sang chain {labChain.id} để ký lệnh.</p>
          )}
          {config.kind === "loading" && view !== "overview" && (
            <Card testid="config-loading">
              <div className="stack" style={{ gap: ".6rem" }}>
                <Spinner label="Đang kết nối backend" />
                <Skeleton w="40%" />
                <Skeleton />
                <Skeleton w="70%" />
              </div>
            </Card>
          )}

          {view === "swap" && (
            <section className="stack" aria-label="swap-view">
              {!isConnected && cfg && (
                <Card>
                  <EmptyLocal />
                  <p className="muted" data-testid="connect-hint">Kết nối ví để xem số dư, lấy token lab và swap. Profile hiện tại: <strong>{cfg.profile}</strong>.</p>
                </Card>
              )}
              {ready && cfg && address && key && (
                <div className="trade-grid" data-testid="product-flow">
                  <div className="col-trade">
                    <SwapFlow owner={address} config={cfg} sessionKey={key} poll={poll} onAccepted={onAccepted} onQuoted={onQuoted} onReplayed={onReplayed} />
                    <Card title="Tài sản" description="Ví của bạn ký lệnh và cấp allowance. Backend không giữ khóa ví hay token.">
                      <div className="wallet" style={{ padding: ".2rem 0 .4rem" }}>
                        <Dot tone={wrongNetwork ? "bad" : "ok"} />
                        <div className="wallet-info">
                          <span className="addr mono">{address}</span>
                          <span className="wallet-meta">chain {chainId} · gas do relayer trả</span>
                        </div>
                      </div>
                      <TokenBalances embedded owner={address} router={cfg.router} tokens={[cfg.tokenA, cfg.tokenB]} />
                      <div style={{ height: ".6rem" }} />
                      <Faucet embedded faucet={cfg.faucet} owner={address} tokens={[cfg.tokenA, cfg.tokenB]} onDripped={onFunded} />
                    </Card>
                  </div>
                  <div className="col-chart">
                    <ChartCard config={cfg} />
                    <PoolPanel pool={cfg.pool} tokens={[cfg.tokenA, cfg.tokenB]} chainId={cfg.chainId} profile={cfg.profile} />
                  </div>
                  <div className="col-trades">
                    <PoolTrades config={cfg} />
                    <NavLinks onNavigate={navigate} />
                  </div>
                  <div className="col-orders">
                    <LoginButton baseUrl={BACKEND_URL} address={address} />
                    <OrderHistory owner={address} baseUrl={BACKEND_URL} refreshKey={accepted} />
                  </div>
                </div>
              )}
            </section>
          )}

          {view === "market" && (ready && cfg ? <Markets config={cfg} onSwap={() => navigate("swap")} /> : <NeedWallet cfg={cfg} />)}
          {view === "liquidity" && (ready && cfg && address ? <LiquidityPage owner={address} config={cfg} /> : <NeedWallet cfg={cfg} />)}
          {view === "history" && (ready && cfg && address ? <><LoginButton baseUrl={BACKEND_URL} address={address} /><HistoryPage owner={address} baseUrl={BACKEND_URL} refreshKey={accepted} /></> : <NeedWallet cfg={cfg} />)}

          {view === "lab" && <LabResults />}
        </main>

        <footer className="footer muted">
          Mọi token, khóa và giao dịch chỉ tồn tại trên chain lab (anvil, chainId {labChain.id}). Không sử dụng với tài sản thật.
        </footer>
      </div>

      <DemoGuide state={demo} open={demoOpen} onClose={closeDemo}
                 onNavigate={navigate} onMarkDone={onMarkDone} onRestart={() => setDemo(INITIAL_DEMO)} />
    </div>
  );
}

/** The strip under the navigation: the pair, then the environment (backend / chain / profile). */
function TickerBar({ cfg, backendDot, profile }: { cfg: AppConfig | null; backendDot: "ok" | "bad" | "pending"; profile?: AppConfig["profile"] }) {
  return (
    <div className="ticker-bar">
      {cfg && <PairTicker cfg={cfg} />}
      <span className="pill" data-testid="backend-pill"><Dot tone={backendDot} /> Backend {backendDot === "ok" ? "online" : backendDot === "bad" ? "mất kết nối" : "đang hỏi"}</span>
      <span className="pill"><Dot tone="ok" /> Chain {labChain.id} · anvil</span>
      {profile && <span className={`pill profile-${profile}`} data-testid="topbar-profile">Profile {profile}</span>}
      <span className="ticker-note">Chỉ dùng trong lab — không có tài sản thật.</span>
    </div>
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

/** Shown instead of the product flow while no wallet is connected: what will appear, without half-rendered forms. */
function EmptyLocal() {
  return (
    <div className="empty" style={{ padding: "1.2rem 0 .4rem" }}>
      <span className="empty-icon"><Icon name="lock" size={22} /></span>
      <b>Kết nối ví để mở trang Giao dịch</b>
      <div className="small">Khối lệnh, tài sản, faucet, thanh khoản và lịch sử lệnh hiện ra sau khi kết nối. Trang Thị trường xem được không cần ví.</div>
    </div>
  );
}

/** Market / liquidity / history need a wallet on the lab chain; say so instead of rendering half a page. */
function NeedWallet({ cfg }: { cfg: AppConfig | null }) {
  return (
    <Card>
      <div className="empty">
        <span className="empty-icon"><Icon name="lock" size={22} /></span>
        <b>Kết nối ví để xem trang này</b>
        <div className="small">Dữ liệu lấy thẳng từ chain lab{cfg ? `, profile đang phục vụ: ${cfg.profile}` : ""}. Bấm Kết nối ví ở góc trên bên phải.</div>
      </div>
    </Card>
  );
}

function NavLinks({ onNavigate }: { onNavigate: (v: View) => void }) {
  const links: { id: View; label: string; icon: IconName }[] = [
    { id: "market", label: "Thị trường", icon: "layers" },
    { id: "liquidity", label: "Thanh khoản", icon: "droplet" },
    { id: "history", label: "Lịch sử lệnh", icon: "clock" },
  ];
  return (
    <Card title="Đi đâu tiếp" className="nav-links">
      <div className="nav-links-grid">
        {links.map((l) => (
          <button key={l.id} type="button" className="nav-link" onClick={() => onNavigate(l.id)}><Icon name={l.icon} size={16} /><span>{l.label}</span><Icon name="arrow" size={14} /></button>
        ))}
      </div>
    </Card>
  );
}
