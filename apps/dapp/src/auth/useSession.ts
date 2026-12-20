/** Wallet-signed JWT session. The token lives in module memory only (never localStorage/cookies),
 * so a page reload or tab close ends the session. */
import { useCallback, useSyncExternalStore } from "react";

export interface Session { token: string | null; address: string | null }
export interface Challenge { nonce: string; exp: number }

/** Byte-for-byte the text services/backend/src/auth/challenge.ts `challengeMessage` verifies. */
export const challengeMessage = (address: string, c: Challenge) =>
  `ecclab login\naddress: ${address.toLowerCase()}\nnonce: ${c.nonce}\nexpires: ${c.exp}`;

const EMPTY: Session = { token: null, address: null };
let state: Session = EMPTY;
const listeners = new Set<() => void>();
const set = (s: Session) => { state = s; listeners.forEach((l) => l()); };

export const sessionStore = {
  getSnapshot: (): Session => state,
  subscribe(l: () => void) { listeners.add(l); return () => { listeners.delete(l); }; },
};

export function logout(): void {
  if (state !== EMPTY) set(EMPTY);
}

/** Bearer token for `owner`, or null (a token minted for another address would only earn a 403). */
export function tokenFor(owner: string): string | null {
  return state.token && state.address?.toLowerCase() === owner.toLowerCase() ? state.token : null;
}

export interface LoginArgs {
  baseUrl: string;
  address: string;
  /** EIP-191 personal_sign over the message (wallet-provided). */
  signMessage: (message: string) => Promise<string>;
  fetchImpl?: typeof fetch;
}

async function post<T>(f: typeof fetch, url: string, body: unknown): Promise<T> {
  const res = await f(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`${pathOf(url)} trả HTTP ${res.status}`);
  return (await res.json()) as T;
}

/**
 * Path of `url`, for the error message. `baseUrl` may be a RELATIVE path (the edge build serves the backend
 * under "/api", see chain.ts), and `new URL(url)` alone throws "Invalid URL" for those — which used to REPLACE
 * the real HTTP status in every login error (14B-51).
 */
function pathOf(url: string): string {
  try {
    return new URL(url, typeof location === "undefined" ? "http://localhost" : location.origin).pathname;
  } catch {
    return url;
  }
}

/** challenge -> wallet signature -> token. The store is only written on full success. */
export async function login({ baseUrl, address, signMessage, fetchImpl = fetch }: LoginArgs): Promise<string> {
  const c = await post<Challenge>(fetchImpl, `${baseUrl}/auth/challenge`, { address });
  if (typeof c.nonce !== "string" || typeof c.exp !== "number") throw new Error("challenge không hợp lệ");
  const signature = await signMessage(challengeMessage(address, c));
  const { token } = await post<{ token?: unknown }>(fetchImpl, `${baseUrl}/auth/token`, { address, signature });
  if (typeof token !== "string" || !token) throw new Error("token không hợp lệ");
  set({ token, address });
  return token;
}

export function useSession(opts?: { baseUrl: string; address?: string; signMessage: (m: string) => Promise<string> }) {
  const s = useSyncExternalStore(sessionStore.subscribe, sessionStore.getSnapshot);
  const doLogin = useCallback(async () => {
    if (!opts?.address) throw new Error("chưa kết nối ví");
    return login({ baseUrl: opts.baseUrl, address: opts.address, signMessage: opts.signMessage });
  }, [opts?.baseUrl, opts?.address, opts?.signMessage]);
  return { token: s.token, address: s.address, isAuthenticated: s.token !== null, login: doLogin, logout };
}
