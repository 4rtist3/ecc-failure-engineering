import { wrongChain } from "../lib/session.js";
import { Icon, shortAddr } from "../ui.js";

export interface ConnectPanelProps {
  address?: string;
  chainId?: number | null;
  expectedChainId: number;
  balance?: string;
  chainName?: string;
  /** Render as the top-bar chip (address, balance, network dot, disconnect) instead of a card. */
  compact?: boolean;
  /** The built-in demo wallet (a public test account), not a wallet of the visitor: always say so. */
  demo?: boolean;
  onConnect: () => void;
  onDisconnect: () => void;
}

/** U01/UI01: connect/disconnect, show address+balance+chain, and block signing on wrong/no chain. */
export function ConnectPanel(p: ConnectPanelProps) {
  const { address, chainId, expectedChainId, balance, chainName, compact, demo, onConnect, onDisconnect } = p;
  const bad = wrongChain(chainId ?? null, expectedChainId);
  if (!address) {
    return (
      <div className="wallet" aria-label="wallet">
        <button type="button" className={`btn btn-primary${compact ? " btn-sm" : ""}`} onClick={onConnect}
                title={demo ? "Trình duyệt chưa có ví: dùng ví demo, một tài khoản thử nghiệm công khai" : undefined}>Kết nối ví</button>
      </div>
    );
  }
  const chainLine = <>Chain {chainId ?? "—"}{chainName ? ` · ${chainName}` : ""} (yêu cầu {expectedChainId})</>;
  if (compact) {
    return (
      <div className="wallet" aria-label="wallet" title={bad ? `Sai mạng — hãy chuyển sang chain ${expectedChainId} trước khi ký.` : undefined}>
        <span className={`dot ${bad ? "bad" : "ok"}`} aria-hidden="true" />
        <div className="wallet-info">
          <span className="addr mono" data-testid="address" title={address}>{shortAddr(address)}</span>
          <span className="wallet-meta">
            {balance !== undefined && <span className="mono" data-testid="balance">{balance} ETH</span>}
            {demo && <span data-testid="demo-wallet" title="Tài khoản thử nghiệm công khai, ai cũng dùng được">ví demo</span>}
            <span data-testid="wallet-chain-id">chain {chainId ?? "—"}</span>
          </span>
        </div>
        {bad ? (
          <span className="alert compact" role="alert" data-testid="wrong-chain-chip">Sai mạng — cần chain {expectedChainId}</span>
        ) : (
          <span data-testid="can-sign" />
        )}
        <button type="button" className="icon-btn" aria-label="Ngắt kết nối" title="Ngắt kết nối" onClick={onDisconnect}>
          <Icon name="x" size={15} />
        </button>
      </div>
    );
  }
  return (
    <section className="card" aria-label="wallet">
      <h2>Ví</h2>
      <p className="mono wrap" data-testid="address">{address}</p>
      <p className="muted" data-testid="wallet-chain-id">Chain: {chainLine}</p>
      {balance !== undefined && <p data-testid="balance">ETH {balance}</p>}
      {bad ? (
        <p className="alert" role="alert">Sai mạng — hãy chuyển sang chain {expectedChainId} trước khi ký.</p>
      ) : (
        <span data-testid="can-sign" />
      )}
      <button type="button" className="btn btn-ghost" onClick={onDisconnect}>Ngắt kết nối</button>
    </section>
  );
}
