import type { JWK } from "jose";
import { createWalletClient, http, parseAbi, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { erc20Abi, labChain, makeClient, routerAbi } from "../../src/chain.js";
import type { AppConfig } from "../../src/config.js";
import { encryptOrderPayload } from "../../src/envelope/client.js";
import { orderTypes, orderDomain } from "../../src/orders/validate.js";

// anvil public dev keys
export const OWNER_PK: Hex = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"; // #1
export const RELAYER_PK: Hex = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"; // #2
export const OTHER_PK: Hex = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"; // #3
// #4 and #5: extra owners, for tests that need several distinct order owners while every account still sits at
// nonce 0 (only one live order may hold an order nonce at a time — see advanceReceived).
export const ACCOUNT4_PK: Hex = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // #4
export const ACCOUNT5_PK: Hex = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"; // #5

export interface OrderJson {
  owner: string; tokenIn: string; tokenOut: string; amountIn: string; minAmountOut: string;
  recipient: string; nonce: string; deadline: string;
}

export async function nextNonce(cfg: AppConfig, owner: Hex): Promise<bigint> {
  return makeClient(cfg).readContract({ address: cfg.router, abi: routerAbi, functionName: "nonces", args: [owner] });
}

export async function makeOrder(cfg: AppConfig, over: Partial<OrderJson> = {}, pk: Hex = OWNER_PK) {
  const acct = privateKeyToAccount(pk);
  const block = await makeClient(cfg).getBlock();
  const order: OrderJson = {
    owner: acct.address,
    tokenIn: cfg.tokenA.address,
    tokenOut: cfg.tokenB.address,
    amountIn: (10n ** 18n).toString(),
    minAmountOut: "1",
    recipient: acct.address,
    nonce: (await nextNonce(cfg, acct.address)).toString(),
    deadline: (block.timestamp + 3600n).toString(),
    ...over,
  };
  const message = Object.fromEntries(
    Object.entries(order).map(([k, v]) => [k, ["amountIn", "minAmountOut", "nonce", "deadline"].includes(k) ? BigInt(v) : v]),
  );
  const signature = await acct.signTypedData({ domain: orderDomain(cfg), types: orderTypes, primaryType: "SwapOrder", message: message as any });
  return { order, signature, payload: { schemaVersion: 1, order, signature } };
}

export const seal = (payload: object, jwk: JWK, kid: string) => encryptOrderPayload(payload, jwk, kid);

export async function approveRouter(cfg: AppConfig, pk: Hex = OWNER_PK, amount = 2n ** 255n) {
  const acct = privateKeyToAccount(pk);
  const wallet = createWalletClient({ account: acct, chain: labChain(cfg), transport: http(cfg.rpcUrl) });
  const hash = await wallet.writeContract({ address: cfg.tokenA.address, abi: erc20Abi, functionName: "approve", args: [cfg.router, amount] });
  await makeClient(cfg).waitForTransactionReceipt({ hash });
}

const faucetAbi = parseAbi(["function drip(address)"]);

/** Lab faucet drip for `pk` (lab chain only): mints `dripA` LBA and `dripB` LBB, so a test that needs a funded
 *  account never depends on what an earlier file left on the chain. */
export async function dripFromFaucet(cfg: AppConfig, pk: Hex) {
  const acct = privateKeyToAccount(pk);
  const wallet = createWalletClient({ account: acct, chain: labChain(cfg), transport: http(cfg.rpcUrl) });
  const hash = await wallet.writeContract({ address: cfg.faucet, abi: faucetAbi, functionName: "drip", args: [acct.address] });
  await makeClient(cfg).waitForTransactionReceipt({ hash });
}
