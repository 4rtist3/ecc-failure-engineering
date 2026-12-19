import { createConnector, http, createConfig, type CreateConnectorFn, type Storage } from "wagmi";
import { injected, mock } from "wagmi/connectors";
import { signerPolicyOf, signSerializedTypedData, type SignerFault } from "@ecclab/crypto-vectors/signer";
import { getAddress, type Hex } from "viem";
import { BACKEND_URL, labChain } from "./chain.js";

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
/** Its private half (anvil's published dev mnemonic) is NOT exported here: it lives in
 * ./anvilDevKey.ts and is imported dynamically, at the one call site that signs with it, so the
 * entry chunk does not carry it (review L11). */

let policy: SignerFault | null = null;
let inflight: Promise<SignerFault> | null = null;

async function readSignerPolicy(baseUrl: string): Promise<SignerFault> {
  let conf: { faults?: unknown } | null = null;
  try {
    const r = await fetch(`${baseUrl}/config`);
    conf = r.ok ? ((await r.json()) as { faults?: unknown }) : null;
  } catch {
    // unreachable backend: keep conf null → the safe default
  }
  policy = signerPolicyOf(conf?.faults);
  return policy;
}

/**
 * Nonce policy of the deployed lab wallet, read once from the backend's /config
 * (`faults.signer`, i.e. deploy/profiles/<profile>.yaml). An unreachable or old backend means
 * the safe default; nothing in the app can set it.
 *
 * A REACHABLE backend that declares a bias this wallet cannot honour is an error, not a fallback:
 * signing deterministically under a profile that claims SEC-N01 is off would misreport the deployed
 * control (the backend refuses such a profile at load time, so this should never fire).
 */
export function labSignerPolicy(baseUrl: string = BACKEND_URL): Promise<SignerFault> {
  if (policy) return Promise.resolve(policy);
  if (!inflight) {
    // A refusal must not be cached: the next call has to read the backend again, so a declaration that was
    // unusable once does not stay an error for the rest of the tab's life.
    inflight = readSignerPolicy(baseUrl).catch((e) => {
      inflight = null;
      throw e;
    });
  }
  return inflight;
}
/** Test hook: forget the cached policy. */
export function resetLabSignerPolicy(): void {
  policy = null;
  inflight = null;
}

/** The lab key is used only for the one account whose key the lab owns, and only when the
 * deployed wallet build is the biased one. Anything else goes to the node as before. */
export function shouldSignLocally(current: SignerFault, from: string | undefined, account: Hex): boolean {
  return current.nonce === "msb_zero" && typeof from === "string" && from.toLowerCase() === account.toLowerCase();
}

/**
 * DEV wallet (VITE_DEV_WALLET): the loopback mock connector, except that the lab account signs
 * EIP-712 locally under the deployed nonce policy instead of asking anvil (whose unlocked-account
 * signing is always deterministic). With SEC-N01 off (profile signer.nonce=msb_zero) every order
 * this wallet signs carries a biased nonce — whoever uses it is the victim of Track E. The policy
 * is a property of the environment read from /config; the UI has no control for it.
 */
export function labWallet(account: Hex): CreateConnectorFn {
  const base = mock({ accounts: [account] });
  return createConnector((config) => {
    const inner = base(config);
    return {
      ...inner,
      async getProvider(args) {
        const provider = await inner.getProvider(args);
        return {
          ...provider,
          request: async ({ method, params }: { method: string; params?: unknown[] | object }) => {
            const current = await labSignerPolicy();
            // viem sends [address, serializedTypedData]
            const from = Array.isArray(params) ? (params[0] as string | undefined) : undefined;
            if (method === "eth_signTypedData_v4" && shouldSignLocally(current, from, account)) {
              const json = Array.isArray(params) ? (params[1] as string) : null;
              if (typeof json === "string") {
                // lazy chunk: the dev key is fetched only here, never by the entry bundle (L11)
                const { ANVIL_DEV_SECRET } = await import("./anvilDevKey.js");
                return signSerializedTypedData(json, ANVIL_DEV_SECRET, current);
              }
            }
            return provider.request({ method, params } as never);
          },
        };
      },
    };
  });
}

/** Pure selector for the DEV wallet: reads the VITE_DEV_WALLET flag and returns the account the
 * lab mock connector should present, or null to keep the real injected wallet (production).
 * "1"/"true" → the default anvil dev account; an explicit 0x address → that account (checksummed). */
export function devWalletAccount(env: { VITE_DEV_WALLET?: string }): Hex | null {
  const v = (env.VITE_DEV_WALLET ?? "").trim();
  if (!v) return null;
  if (v === "1" || v === "true") return ANVIL_DEV_ACCOUNT;
  return getAddress(v);
}

/** Connector list for the app: the loopback lab wallet in dev (so a browser with no extension
 * can sign against anvil's unlocked account), otherwise the real injected wallet. */
export function selectConnectors(env: { VITE_DEV_WALLET?: string }): CreateConnectorFn[] {
  const dev = devWalletAccount(env);
  return dev ? [labWallet(dev)] : [injected()];
}
