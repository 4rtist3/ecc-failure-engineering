import { createConnector, http, createConfig, type CreateConnectorFn, type Storage } from "wagmi";
import { injected, mock } from "wagmi/connectors";
import { signerPolicyOf, signSerializedTypedData, type SignerFault } from "@ecclab/crypto-vectors/signer";
import { createWalletClient, custom, getAddress, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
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

/** The lab key signs only for the one account whose key the lab owns; anything else goes to the node as before. */
export function shouldSignLocally(from: unknown, account: Hex): boolean {
  return account === ANVIL_DEV_ACCOUNT && typeof from === "string" && from.toLowerCase() === account.toLowerCase();
}

/**
 * Demo wallet (VITE_DEV_WALLET): the loopback mock connector, except that it holds its own key like any real
 * wallet — transactions, login messages and EIP-712 orders are signed here, and the node only ever receives
 * `eth_sendRawTransaction`. That is what lets it work through the RPC gateway, which refuses to let the node sign.
 *
 * Orders are signed under the deployed nonce policy: with SEC-N01 off (profile signer.nonce=msb_zero) every order
 * this wallet signs carries a biased nonce — whoever uses it is the victim of Track E. The policy is a property of
 * the environment read from /config; the UI has no control for it.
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
            const p = Array.isArray(params) ? params : [];
            const forward = () => provider.request({ method, params } as never);
            // lazy chunk: the dev key is fetched only when something is signed, never by the entry bundle (L11)
            const secret = async () => (await import("./anvilDevKey.js")).ANVIL_DEV_SECRET;
            // viem sends [address, serializedTypedData]
            if (method === "eth_signTypedData_v4" && shouldSignLocally(p[0], account) && typeof p[1] === "string") {
              const current = await labSignerPolicy();
              return signSerializedTypedData(p[1], await secret(), current);
            }
            // [message, address]
            if (method === "personal_sign" && shouldSignLocally(p[1], account)) {
              return privateKeyToAccount(await secret()).signMessage({ message: { raw: p[0] as Hex } });
            }
            if (method === "eth_sendTransaction" && shouldSignLocally((p[0] as { from?: unknown } | undefined)?.from, account)) {
              const tx = p[0] as { to?: Hex; data?: Hex; value?: Hex; gas?: Hex };
              const client = createWalletClient({
                account: privateKeyToAccount(await secret()),
                chain: labChain,
                transport: custom({ request: (r) => provider.request(r as never) }, { retryCount: 0 }),
              });
              return client.sendTransaction({
                to: tx.to,
                data: tx.data,
                ...(tx.value ? { value: BigInt(tx.value) } : {}),
                ...(tx.gas ? { gas: BigInt(tx.gas) } : {}),
              });
            }
            return forward();
          },
        };
      },
    };
  });
}

/** Pure selector for the demo wallet: reads the VITE_DEV_WALLET flag and returns the account the
 * lab mock connector should present, or null to keep the real injected wallet (production).
 * "1"/"true" → the default anvil dev account; an explicit 0x address → that account (checksummed);
 * "auto" (the ecclab/edge image) → the visitor's own browser wallet when there is one, else the default account. */
export function devWalletAccount(env: { VITE_DEV_WALLET?: string }, hasInjected = false): Hex | null {
  const v = (env.VITE_DEV_WALLET ?? "").trim();
  if (!v || (v === "auto" && hasInjected)) return null;
  if (v === "1" || v === "true" || v === "auto") return ANVIL_DEV_ACCOUNT;
  return getAddress(v);
}

/** Connector list for the app: the demo wallet when the build selects it (so a browser with no extension
 * can trade), otherwise the real injected wallet. */
export function selectConnectors(env: { VITE_DEV_WALLET?: string }, hasInjected = "ethereum" in globalThis): CreateConnectorFn[] {
  const dev = devWalletAccount(env, hasInjected);
  return dev ? [labWallet(dev)] : [injected()];
}
