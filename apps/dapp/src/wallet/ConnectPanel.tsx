import { wrongChain } from "../lib/session.js";

export interface ConnectPanelProps {
  address?: string;
  chainId?: number | null;
  expectedChainId: number;
  balance?: string;
  onConnect: () => void;
  onDisconnect: () => void;
}

/** U01/UI01: connect/disconnect, show address+balance, and block signing on wrong/no chain. */
export function ConnectPanel({ address, chainId, expectedChainId, balance, onConnect, onDisconnect }: ConnectPanelProps) {
  if (!address) {
    return (
      <section aria-label="wallet">
        <button type="button" onClick={onConnect}>Kết nối ví</button>
      </section>
    );
  }
  const bad = wrongChain(chainId ?? null, expectedChainId);
  return (
    <section aria-label="wallet">
      <p data-testid="address">{address}</p>
      {balance !== undefined && <p data-testid="balance">{balance}</p>}
      {bad ? (
        <p role="alert">Sai mạng — hãy chuyển sang chain {expectedChainId} trước khi ký.</p>
      ) : (
        <span data-testid="can-sign" />
      )}
      <button type="button" onClick={onDisconnect}>Ngắt kết nối</button>
    </section>
  );
}
