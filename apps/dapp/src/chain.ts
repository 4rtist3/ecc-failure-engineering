import { defineChain } from "viem";

/** Backend origin. Dev: loopback API. Behind the compose edge: build with VITE_BACKEND_URL=/api (same origin). */
export const BACKEND_URL: string = import.meta.env?.VITE_BACKEND_URL ?? "http://127.0.0.1:18080";

/**
 * JSON-RPC endpoint of the chain the BACKEND settles on: its gateway (`/rpc`, services/backend/src/api/routes/rpc.ts).
 * Going through the backend means the page can never read one chain while the relayer submits to another, and works
 * behind the edge, where the chain itself is not published. Absolute, because a wallet asked to add this network
 * keeps the URL. VITE_RPC_URL points somewhere else (e.g. a bare anvil).
 */
export function rpcUrl(env: { VITE_RPC_URL?: string }, backendUrl: string, origin: string | undefined): string {
  const url = env.VITE_RPC_URL?.trim() || `${backendUrl}/rpc`;
  return url.startsWith("/") && origin ? `${origin}${url}` : url;
}

/** Local anvil chain (M2 deployment target). */
export const labChain = defineChain({
  id: 31337,
  name: "ECC Lab (anvil)",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [rpcUrl(import.meta.env ?? {}, BACKEND_URL, globalThis.location?.origin)] } },
});

/** Read-only lab evidence bundle written by `python -m lab.reporting.dashboard --bundle apps/dapp/public/lab`. */
export const LAB_RUNS_URL: string = import.meta.env?.VITE_LAB_RUNS_URL ?? "/lab/lab-runs.json";
