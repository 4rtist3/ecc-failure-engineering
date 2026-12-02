import { createPublicClient, defineChain, http, parseAbi, type PublicClient } from "viem";
import type { AppConfig } from "./config.js";

export const routerAbi = parseAbi([
  "struct SwapOrder { address owner; address tokenIn; address tokenOut; uint256 amountIn; uint256 minAmountOut; address recipient; uint256 nonce; uint256 deadline; }",
  "function executeSwap(SwapOrder o, bytes signature) returns (uint256)",
  "function nonces(address owner) view returns (uint256)",
  "function pool() view returns (address)",
  "function domainSeparator() view returns (bytes32)",
  "event SwapExecuted(bytes32 indexed orderHash, address indexed owner, address indexed recipient, address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 orderNonce)",
  "error AlreadyInitialized()",
  "error NotInitialized()",
  "error NotDeployer()",
  "error Expired()",
  "error InvalidOrder()",
  "error InvalidPair()",
  "error InvalidNonce()",
  "error InvalidSignature()",
  "error InsufficientOutput()",
  "error InsufficientInput()",
  "error InsufficientLiquidity()",
  "error InsufficientAmount()",
  "error InvalidToken()",
  "error OnlyRouter()",
  "error Overflow()",
  "error InsufficientInputAmount()",
  "error ReentrancyGuardReentrantCall()",
  "error SafeERC20FailedOperation(address token)",
  "error ERC20InsufficientAllowance(address spender, uint256 allowance, uint256 needed)",
  "error ERC20InsufficientBalance(address sender, uint256 balance, uint256 needed)",
]);

export const poolAbi = parseAbi([
  "function getReserves() view returns (uint112, uint112)",
  "function quoteExactInput(address tokenIn, uint256 amountIn) view returns (uint256)",
  "function token0() view returns (address)",
  "function token1() view returns (address)",
]);

export const erc20Abi = parseAbi([
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address, address) view returns (uint256)",
  "function approve(address, uint256) returns (bool)",
]);

export function labChain(cfg: AppConfig) {
  return defineChain({
    id: cfg.chainId,
    name: "ecclab",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [cfg.rpcUrl] } },
  });
}

export function makeClient(cfg: AppConfig): PublicClient {
  // cacheTime 0: viem otherwise caches eth_blockNumber for the polling interval and the indexer reads a stale head.
  return createPublicClient({ chain: labChain(cfg), cacheTime: 0, transport: http(cfg.rpcUrl, { retryCount: 0, timeout: 5_000 }) });
}

/** Readiness: the RPC is the chain the manifest describes (chainId, genesis hash, code at router/pool). */
export async function checkChain(cfg: AppConfig, client: PublicClient): Promise<{ ready: boolean; problems: string[] }> {
  const problems: string[] = [];
  try {
    const chainId = await client.getChainId();
    if (chainId !== cfg.chainId) problems.push(`chainId ${chainId} != manifest ${cfg.chainId}`);
    const genesis = await client.getBlock({ blockNumber: 0n });
    if (!cfg.genesisHash || genesis.hash.toLowerCase() !== cfg.genesisHash.toLowerCase()) problems.push("genesis hash differs from manifest");
    for (const [name, addr] of [["router", cfg.router], ["pool", cfg.pool]] as const) {
      const code = await client.getCode({ address: addr });
      if (!code || code === "0x") problems.push(`no code at ${name}`);
    }
  } catch {
    problems.push("rpc unreachable");
  }
  return { ready: problems.length === 0, problems };
}
