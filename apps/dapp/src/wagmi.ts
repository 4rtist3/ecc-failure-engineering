import { http, createConfig, type CreateConnectorFn, type Storage } from "wagmi";
import { injected, mock } from "wagmi/connectors";
import { getAddress, type Hex } from "viem";
import { labChain } from "./chain.js";

/** storage: pass null in tests (jsdom localStorage needs a file path); undefined uses the default. */
export function createAppConfig(connectors: CreateConnectorFn[] = [injected()], storage?: Storage | null) {
  return createConfig({
    chains: [labChain],
    connectors,
    transports: { [labChain.id]: http() },
    ...(storage !== undefined ? { storage } : {}),
  });
}

/** anvil dev account #1 (public dev key) — the owner the Seed script funds with LBA/LBB. */
export const ANVIL_DEV_ACCOUNT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" as const;

/** Pure selector for the DEV wallet: reads the VITE_DEV_WALLET flag and returns the account the
 * lab mock connector should present, or null to keep the real injected wallet (production).
 * "1"/"true" → the default anvil dev account; an explicit 0x address → that account (checksummed). */
export function devWalletAccount(env: { VITE_DEV_WALLET?: string }): Hex | null {
  const v = (env.VITE_DEV_WALLET ?? "").trim();
  if (!v) return null;
  if (v === "1" || v === "true") return ANVIL_DEV_ACCOUNT;
  return getAddress(v);
}

/** Connector list for the app: the loopback mock wallet in dev (so a browser with no extension
 * can sign against anvil's unlocked account), otherwise the real injected wallet. */
export function selectConnectors(env: { VITE_DEV_WALLET?: string }): CreateConnectorFn[] {
  const dev = devWalletAccount(env);
  return dev ? [mock({ accounts: [dev] })] : [injected()];
}
