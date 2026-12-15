import { defineChain } from "viem";

/** Local anvil chain (M2 deployment target). */
export const labChain = defineChain({
  id: 31337,
  name: "ECC Lab (anvil)",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8545"] } },
});

/** Backend origin. Dev: loopback API. Behind the compose edge: build with VITE_BACKEND_URL=/api (same origin). */
export const BACKEND_URL: string = import.meta.env?.VITE_BACKEND_URL ?? "http://127.0.0.1:18080";

/** Read-only lab evidence bundle written by `python -m lab.reporting.dashboard --bundle apps/dapp/public/lab`. */
export const LAB_RUNS_URL: string = import.meta.env?.VITE_LAB_RUNS_URL ?? "/lab/lab-runs.json";
