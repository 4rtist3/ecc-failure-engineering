import { useState } from "react";
import { useSignMessage } from "wagmi";
import { useSession } from "./useSession.js";

export interface LoginButtonProps { baseUrl: string; address?: string }

/** Sign-in with the connected wallet (EIP-191) so the order history can be read. */
export function LoginButton({ baseUrl, address }: LoginButtonProps) {
  const { signMessageAsync } = useSignMessage();
  const signMessage = (message: string) => signMessageAsync({ message });
  const session = useSession({ baseUrl, address, signMessage });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const authed = session.isAuthenticated && session.address?.toLowerCase() === address?.toLowerCase();

  if (authed) {
    return (
      <span className="row" data-testid="session-state" data-state="logged-in">
        <span className="badge badge-ok">Đã đăng nhập</span>
        <button type="button" className="btn btn-ghost btn-sm" onClick={session.logout}>Đăng xuất</button>
      </span>
    );
  }
  return (
    <span className="row" data-testid="session-state" data-state="logged-out">
      <button type="button" className="btn btn-primary btn-sm" disabled={!address || busy}
        onClick={() => { setBusy(true); setError(null); session.login().catch((e) => setError((e as Error).message)).finally(() => setBusy(false)); }}>
        {busy ? "Đang ký…" : "Đăng nhập bằng ví"}
      </button>
      {error && <span className="alert compact" role="alert">{error}</span>}
    </span>
  );
}
