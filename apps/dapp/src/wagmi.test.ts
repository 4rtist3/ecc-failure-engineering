import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { getTypesForEIP712Domain, hashTypedData, parseSignature, parseTransaction, recoverAddress, recoverMessageAddress, recoverTransactionAddress, serializeTypedData, stringToHex, type EIP1193Provider, type Hex, type TypedDataDefinition } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import type { CreateConnectorFn } from "wagmi";
import { HALF_N, SECP256K1_N } from "@ecclab/crypto-vectors/policy";
import { labChain, rpcUrl } from "./chain.js";
import { ANVIL_DEV_ACCOUNT, devWalletAccount, labSignerPolicy, labWallet, resetLabSignerPolicy, selectConnectors, shouldSignLocally } from "./wagmi.js";

const fakeConfig = { chains: [labChain], emitter: { emit() {} } } as never;
const connectorType = (fn: CreateConnectorFn) => fn(fakeConfig).type;

/** Exactly what viem's signTypedData action puts on the wire: EIP712Domain types derived from the domain. */
const onTheWire = (td: TypedDataDefinition) =>
  serializeTypedData({ ...td, domain: td.domain!, types: { EIP712Domain: getTypesForEIP712Domain({ domain: td.domain! }), ...td.types } } as unknown as TypedDataDefinition);

// 14B-120: this file used to be the ONE static importer of the dev-key module, which made it a second entry
// that pulls the key chunk in eagerly should anything import it from outside a test run. The key is loaded
// dynamically here too, and bundle.test.ts asserts that no source file imports it statically.
let ANVIL_DEV_SECRET: Hex;
let acct: ReturnType<typeof privateKeyToAccount>;
let typedData: TypedDataDefinition;

beforeAll(async () => {
  ({ ANVIL_DEV_SECRET } = await import("./anvilDevKey.js"));
  acct = privateKeyToAccount(ANVIL_DEV_SECRET);
  typedData = {
    domain: { name: "ECCLabSwapRouter", version: "1", chainId: 31337, verifyingContract: "0x0000000000000000000000000000000000000042" },
    types: { SwapOrder: [{ name: "owner", type: "address" }, { name: "nonce", type: "uint256" }] },
    primaryType: "SwapOrder",
    message: { owner: acct.address, nonce: 7n },
  } as unknown as TypedDataDefinition;
});

const invN = (a: bigint) => {
  let r = 1n;
  for (let e = SECP256K1_N - 2n, b = a % SECP256K1_N; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % SECP256K1_N;
    b = (b * b) % SECP256K1_N;
  }
  return r;
};

/** size of the nonce behind a low-s signature: k or n−k, whichever is small. */
function nonceSize(digest: Hex, sig: Hex): bigint {
  const { r, s } = parseSignature(sig);
  let k = (((BigInt(digest) + BigInt(r) * BigInt(ANVIL_DEV_SECRET)) * invN(BigInt(s))) % SECP256K1_N + SECP256K1_N) % SECP256K1_N;
  k = k < SECP256K1_N - k ? k : SECP256K1_N - k;
  return k;
}

function stubBackend(signer: { nonce: string; zero_msb_bits: number } | null) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (String(url).endsWith("/config")) return { ok: !!signer, json: async () => ({ chainId: 31337, profile: "x", faults: { signer } }) } as unknown as Response;
      throw new Error(`RPC is not available in unit tests (${url})`);
    }),
  );
}

async function labProvider(): Promise<EIP1193Provider> {
  const connector = labWallet(ANVIL_DEV_ACCOUNT)(fakeConfig);
  return connector.getProvider() as Promise<EIP1193Provider>;
}

afterEach(() => {
  resetLabSignerPolicy();
  vi.unstubAllGlobals();
});

describe("devWalletAccount (dev-only mock wallet selector)", () => {
  it("returns null when the flag is unset (production: real injected wallet)", () => {
    expect(devWalletAccount({})).toBeNull();
    expect(devWalletAccount({ VITE_DEV_WALLET: "" })).toBeNull();
  });

  it("uses the default anvil dev account when the flag is '1' or 'true'", () => {
    expect(devWalletAccount({ VITE_DEV_WALLET: "1" })).toBe(ANVIL_DEV_ACCOUNT);
    expect(devWalletAccount({ VITE_DEV_WALLET: "true" })).toBe(ANVIL_DEV_ACCOUNT);
  });

  it("checksums an explicit account address passed in the flag", () => {
    const lower = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc";
    expect(devWalletAccount({ VITE_DEV_WALLET: lower })).toBe("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC");
  });

  it("the dev build always goes through the lab wallet; production never does", () => {
    expect(selectConnectors({ VITE_DEV_WALLET: "1" })).toHaveLength(1);
    expect(connectorType(selectConnectors({ VITE_DEV_WALLET: "1" })[0])).toBe("mock");
    expect(connectorType(selectConnectors({})[0])).not.toBe("mock");
  });
});

describe("the build served at the edge (VITE_DEV_WALLET=auto)", () => {
  it("prefers the visitor's own wallet and falls back to the demo wallet", () => {
    expect(devWalletAccount({ VITE_DEV_WALLET: "auto" }, true)).toBeNull();
    expect(devWalletAccount({ VITE_DEV_WALLET: "auto" }, false)).toBe(ANVIL_DEV_ACCOUNT);
    expect(connectorType(selectConnectors({ VITE_DEV_WALLET: "auto" }, true)[0])).toBe("injected");
    expect(connectorType(selectConnectors({ VITE_DEV_WALLET: "auto" }, false)[0])).toBe("mock");
  });

  it("reads the chain through the backend's gateway, as an absolute same-origin URL", () => {
    expect(rpcUrl({}, "/api", "https://127.0.0.1:8443")).toBe("https://127.0.0.1:8443/api/rpc");
    expect(rpcUrl({}, "http://127.0.0.1:18080", "http://127.0.0.1:5173")).toBe("http://127.0.0.1:18080/rpc");
    expect(rpcUrl({ VITE_RPC_URL: "http://127.0.0.1:8545" }, "/api", "https://127.0.0.1:8443")).toBe("http://127.0.0.1:8545");
  });
});

describe("the demo wallet holds its own key: the node never signs", () => {
  const TO = "0x0000000000000000000000000000000000000042";

  it("eth_sendTransaction becomes a locally signed eth_sendRawTransaction", async () => {
    const calls: { method: string; params: unknown[] }[] = [];
    const answers: Record<string, unknown> = {
      eth_chainId: "0x7a69", eth_getTransactionCount: "0x5", eth_estimateGas: "0x5208", eth_maxPriorityFeePerGas: "0x1", eth_gasPrice: "0x2",
      eth_getBlockByNumber: { number: "0x1", baseFeePerGas: "0x1", timestamp: "0x1", transactions: [] }, eth_sendRawTransaction: `0x${"ab".repeat(32)}`,
    };
    vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init: { body: string }) => {
      const b = JSON.parse(init.body);
      calls.push(b);
      const body = b.method in answers ? { result: answers[b.method] } : { error: { code: -32601, message: "the method is not available through this gateway" } };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: b.id, ...body }), { headers: { "content-type": "application/json" } });
    }));
    const provider = await labProvider();
    const hash = await provider.request({ method: "eth_sendTransaction", params: [{ from: ANVIL_DEV_ACCOUNT, to: TO, data: "0x1234" }] } as never);
    expect(hash).toBe(answers.eth_sendRawTransaction);
    expect(calls.map((c) => c.method)).not.toContain("eth_sendTransaction");
    const raw = calls.find((c) => c.method === "eth_sendRawTransaction")!.params[0] as Hex;
    expect(parseTransaction(raw)).toMatchObject({ to: TO, data: "0x1234", nonce: 5, chainId: 31337 });
    expect(await recoverTransactionAddress({ serializedTransaction: raw as never })).toBe(acct.address);
  });

  it("personal_sign (login) is signed locally", async () => {
    stubBackend(null);
    const provider = await labProvider();
    const sig = (await provider.request({ method: "personal_sign", params: [stringToHex("đăng nhập"), ANVIL_DEV_ACCOUNT] } as never)) as Hex;
    expect(await recoverMessageAddress({ message: "đăng nhập", signature: sig })).toBe(acct.address);
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("lab wallet nonce policy (SEC-N01) — read from /config, never from the app", () => {
  it("shouldSignLocally: only the one account whose key the lab owns", () => {
    const other = "0x0000000000000000000000000000000000000001";
    expect(shouldSignLocally(ANVIL_DEV_ACCOUNT, ANVIL_DEV_ACCOUNT)).toBe(true);
    expect(shouldSignLocally(ANVIL_DEV_ACCOUNT.toLowerCase(), ANVIL_DEV_ACCOUNT)).toBe(true);
    expect(shouldSignLocally(other, ANVIL_DEV_ACCOUNT)).toBe(false);
    expect(shouldSignLocally(other, other)).toBe(false); // a wallet configured for another address has no key here
    expect(shouldSignLocally(undefined, ANVIL_DEV_ACCOUNT)).toBe(false);
  });

  it("msb_zero build: the wallet signs locally with a biased nonce and recovers to its own address", async () => {
    stubBackend({ nonce: "msb_zero", zero_msb_bits: 8 });
    const provider = await labProvider();
    for (let i = 0; i < 12; i++) {
      const td = { ...typedData, message: { owner: acct.address, nonce: 7n + BigInt(i) } } as TypedDataDefinition;
      const sig = (await provider.request({ method: "eth_signTypedData_v4", params: [ANVIL_DEV_ACCOUNT, onTheWire(td)] } as never)) as Hex;
      const digest = hashTypedData(td);
      expect(await recoverAddress({ hash: digest, signature: sig })).toBe(acct.address);
      expect(BigInt(parseSignature(sig).s)).toBeLessThanOrEqual(HALF_N);
      expect(nonceSize(digest, sig)).toBeLessThan(2n ** 248n); // top 8 bits of k are zero
      expect(sig).not.toBe(await acct.signTypedData(td)); // not the node's deterministic signature
    }
    expect(fetch).toHaveBeenCalledTimes(1); // /config is read once, then cached
  });

  it("deterministic build: the wallet signs locally with the ordinary RFC 6979 nonce", async () => {
    stubBackend({ nonce: "deterministic", zero_msb_bits: 0 });
    const provider = await labProvider();
    const sig = await provider.request({ method: "eth_signTypedData_v4", params: [ANVIL_DEV_ACCOUNT, onTheWire(typedData)] } as never);
    expect(sig).toBe(await acct.signTypedData(typedData));
  });

  it("another account is never signed with the lab key, whatever the policy says", async () => {
    stubBackend({ nonce: "msb_zero", zero_msb_bits: 8 });
    const provider = await labProvider();
    const other = "0x0000000000000000000000000000000000000001";
    await expect(provider.request({ method: "eth_signTypedData_v4", params: [other, onTheWire(typedData)] } as never)).rejects.toThrow(/RPC is not available/);
  });

  it("an unreachable or old backend means the safe default", async () => {
    stubBackend(null);
    expect(await labSignerPolicy("http://lab.invalid")).toEqual({ nonce: "deterministic", zero_msb_bits: 0 });
    resetLabSignerPolicy();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("down"); }));
    expect(await labSignerPolicy("http://lab.invalid")).toEqual({ nonce: "deterministic", zero_msb_bits: 0 });
  });

  it("a backend that declares a bias the wallet cannot honour is an error, never a silent downgrade", async () => {
    for (const signer of [{ nonce: "msb_zero", zero_msb_bits: 0 }, { nonce: "msb_zero" }]) {
      resetLabSignerPolicy();
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => ({ ok: true, json: async () => ({ faults: { signer } }) }) as unknown as Response),
      );
      await expect(labSignerPolicy("http://lab.invalid")).rejects.toThrow(/zero_msb_bits/);
    }
  });

  it("a refusal is not cached: once the backend declares something usable, the next read sees it", async () => {
    const signer = { nonce: "msb_zero", zero_msb_bits: 0 };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: true, json: async () => ({ faults: { signer } }) }) as unknown as Response),
    );
    await expect(labSignerPolicy("http://lab.invalid")).rejects.toThrow(/zero_msb_bits/);
    signer.zero_msb_bits = 8; // the deployment was fixed while the tab stayed open
    expect(await labSignerPolicy("http://lab.invalid")).toEqual({ nonce: "msb_zero", zero_msb_bits: 8 });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});
