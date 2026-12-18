import {
  BaseError,
  ContractFunctionRevertedError,
  createWalletClient,
  decodeEventLog,
  encodeFunctionData,
  http,
  keccak256,
  type Hex,
  type PrivateKeyAccount,
} from "viem";
import { labChain, makeClient, routerAbi } from "../chain.js";
import type { AppConfig } from "../config.js";
import type { SignedOrder } from "../orders/validate.js";

export interface Receipt {
  status: "success" | "reverted";
  blockNumber: bigint;
  /** amountOut from the Router's SwapExecuted log in this receipt, if present */
  amountOut?: bigint;
}

/** Everything the relayer needs from the chain; a seam for fault injection in tests. */
export interface RelayRpc {
  sender: Hex;
  getGenesisHash(): Promise<Hex>;
  simulate(order: SignedOrder, signature: Hex): Promise<{ ok: true } | { ok: false; reason: string }>;
  /**
   * Sign the relay tx for `gasNonce`. `gasPrice` is optional: omit it to take the node's current
   * price (first attempt); pass it to sign a replacement at a specific, higher fee.
   */
  signTransaction(order: SignedOrder, signature: Hex, gasNonce: number, gasPrice?: bigint): Promise<{ raw: Hex; hash: Hex; gasPrice: bigint }>;
  sendRawTransaction(raw: Hex): Promise<Hex>;
  getTransactionReceipt(hash: Hex): Promise<Receipt | null>;
  isKnownTransaction(hash: Hex): Promise<boolean>;
  getTransactionCount(tag: "latest" | "pending"): Promise<number>;
}

const GAS_LIMIT = 500_000n;

/** A contract revert (decodable or not) is a rejection; anything else is an RPC problem (null → retry later). */
export function classifySimulationError(err: unknown): { ok: false; reason: string } | null {
  const reverted =
    err instanceof ContractFunctionRevertedError
      ? err
      : err instanceof BaseError
        ? err.walk((e) => e instanceof ContractFunctionRevertedError)
        : null;
  if (reverted instanceof ContractFunctionRevertedError) return { ok: false, reason: reverted.data?.errorName ?? "reverted" };
  return null;
}

export function viemRelayRpc(cfg: AppConfig, account: PrivateKeyAccount): RelayRpc {
  const client = makeClient(cfg);
  const wallet = createWalletClient({ account, chain: labChain(cfg), transport: http(cfg.rpcUrl, { retryCount: 0, timeout: 5_000 }) });
  return {
    sender: account.address,
    getGenesisHash: async () => (await client.getBlock({ blockNumber: 0n })).hash,
    async simulate(order, signature) {
      try {
        await client.simulateContract({ account: account.address, address: cfg.router, abi: routerAbi, functionName: "executeSwap", args: [order, signature] });
        return { ok: true };
      } catch (err) {
        const rejected = classifySimulationError(err);
        if (rejected) return rejected;
        throw err; // RPC failure, not a revert: let the caller retry later
      }
    },
    async signTransaction(order, signature, gasNonce, gasPrice) {
      const price = gasPrice ?? (await client.getGasPrice());
      const raw = await wallet.signTransaction({
        to: cfg.router,
        data: encodeFunctionData({ abi: routerAbi, functionName: "executeSwap", args: [order, signature] }),
        nonce: gasNonce,
        gas: GAS_LIMIT,
        gasPrice: price,
        chain: labChain(cfg),
      });
      return { raw, hash: keccak256(raw), gasPrice: price };
    },
    sendRawTransaction: (raw) => client.sendRawTransaction({ serializedTransaction: raw }),
    async getTransactionReceipt(hash) {
      try {
        const r = await client.getTransactionReceipt({ hash });
        let amountOut: bigint | undefined;
        for (const log of r.logs) {
          if (log.address.toLowerCase() !== cfg.router.toLowerCase()) continue;
          try {
            const ev = decodeEventLog({ abi: routerAbi, data: log.data, topics: log.topics });
            if (ev.eventName === "SwapExecuted") amountOut = ev.args.amountOut;
          } catch {
            // not a Router event we know
          }
        }
        return { status: r.status, blockNumber: r.blockNumber, amountOut };
      } catch (err) {
        if (err instanceof BaseError && err.name === "TransactionReceiptNotFoundError") return null;
        throw err;
      }
    },
    async isKnownTransaction(hash) {
      try {
        await client.getTransaction({ hash });
        return true;
      } catch (err) {
        if (err instanceof BaseError && err.name === "TransactionNotFoundError") return false;
        throw err;
      }
    },
    getTransactionCount: (tag) => client.getTransactionCount({ address: account.address, blockTag: tag }),
  };
}

export interface Faults {
  /** broadcast reaches the node, then the response is lost */
  sendThenThrow?: boolean;
  /** broadcast "succeeds" but the node never saw it (dropped) */
  sendDrops?: boolean;
  /** every read (receipt, tx, count) throws */
  readsThrow?: boolean;
}

export function faultyRpc(inner: RelayRpc, faults: Faults): RelayRpc {
  const boom = () => {
    throw new Error("injected rpc failure");
  };
  return {
    ...inner,
    async sendRawTransaction(raw) {
      if (faults.sendDrops) return keccak256(raw);
      const h = await inner.sendRawTransaction(raw);
      if (faults.sendThenThrow) boom();
      return h;
    },
    getTransactionReceipt: (h) => (faults.readsThrow ? Promise.reject(new Error("injected rpc failure")) : inner.getTransactionReceipt(h)),
    isKnownTransaction: (h) => (faults.readsThrow ? Promise.reject(new Error("injected rpc failure")) : inner.isKnownTransaction(h)),
    getTransactionCount: (t) => (faults.readsThrow ? Promise.reject(new Error("injected rpc failure")) : inner.getTransactionCount(t)),
  };
}
