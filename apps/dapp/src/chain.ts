import { defineChain } from "viem";

/** Local anvil chain (M2 deployment target). */
export const labChain = defineChain({
  id: 31337,
  name: "ECC Lab (anvil)",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["http://127.0.0.1:8545"] } },
});

export const BACKEND_URL = import.meta.env?.VITE_BACKEND_URL ?? "http://127.0.0.1:18080";
