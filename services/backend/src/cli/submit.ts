import { signerPolicyOf, signTypedDataWithPolicy } from "@ecclab/crypto-vectors/signer";
import { createWalletClient, http, parseUnits, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { erc20Abi, labChain, makeClient, routerAbi } from "../chain.js";
import type { AppConfig } from "../config.js";
import { encryptOrderPayload } from "../envelope/client.js";
import { orderDomain, orderTypes } from "../orders/validate.js";

export interface SubmitArgs {
  apiUrl: string;
  rpcUrl: string;
  privateKey: Hex;
  from: "LBA" | "LBB";
  amount: string;
  slippageBps?: number;
}

const getJson = async (url: string) => {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json() as Promise<any>;
};

/** CLI client: config + receiver key from the API, approve if needed, sign EIP-712 with the lab
 * wallet build the environment publishes (/config.faults.signer — SEC-E01), encrypt, POST. */
export async function cliSubmit(a: SubmitArgs): Promise<{ orderHash: string; status: string }> {
  const conf = await getJson(`${a.apiUrl}/config`);
  const rk = await getJson(`${a.apiUrl}/receiver-key`);
  const cfg = { chainId: conf.chainId, rpcUrl: a.rpcUrl, router: conf.router } as AppConfig;
  const [tin, tout] = a.from === "LBA" ? [conf.tokenA, conf.tokenB] : [conf.tokenB, conf.tokenA];
  const amountIn = parseUnits(a.amount, tin.decimals);
  const acct = privateKeyToAccount(a.privateKey);
  const client = makeClient(cfg);
  const wallet = createWalletClient({ account: acct, chain: labChain(cfg), transport: http(a.rpcUrl) });

  const allowance = await client.readContract({ address: tin.address, abi: erc20Abi, functionName: "allowance", args: [acct.address, conf.router] });
  if (allowance < amountIn) {
    const hash = await wallet.writeContract({ address: tin.address, abi: erc20Abi, functionName: "approve", args: [conf.router, amountIn] });
    await client.waitForTransactionReceipt({ hash });
  }
  const quote = await getJson(`${a.apiUrl}/quote?tokenIn=${tin.address}&amountIn=${amountIn}`);
  const minOut = (BigInt(quote.amountOut) * BigInt(10_000 - (a.slippageBps ?? 50))) / 10_000n;
  const nonce = await client.readContract({ address: conf.router, abi: routerAbi, functionName: "nonces", args: [acct.address] });
  const block = await client.getBlock();
  const message = {
    owner: acct.address, tokenIn: tin.address, tokenOut: tout.address, amountIn, minAmountOut: minOut > 0n ? minOut : 1n,
    recipient: acct.address, nonce, deadline: block.timestamp + 600n,
  };
  const policy = signerPolicyOf(conf.faults);
  const signature = await signTypedDataWithPolicy(
    { domain: orderDomain(cfg), types: orderTypes, primaryType: "SwapOrder", message },
    a.privateKey,
    policy,
  );
  const order = Object.fromEntries(Object.entries(message).map(([k, v]) => [k, typeof v === "bigint" ? v.toString() : v]));
  const jwe = await encryptOrderPayload({ schemaVersion: 1, order, signature }, rk.jwk, rk.kid);
  const r = await fetch(`${a.apiUrl}/orders`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jwe }) });
  const body = (await r.json()) as any;
  if (r.status !== 202) throw new Error(`order refused: ${body.code} ${body.message}`);
  return { orderHash: body.orderHash, status: body.status };
}
