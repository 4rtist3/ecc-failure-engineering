import { parseAbi } from "viem";

export const erc20Abi = parseAbi([
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function balanceOf(address) view returns (uint256)",
  "function decimals() view returns (uint8)",
  "function symbol() view returns (string)",
]);
export const routerAbi = parseAbi(["function nonces(address) view returns (uint256)"]);

/** Pool = ConstantProductPool; it is also the LP token (ERC20). Reserves are in token0/token1 order. */
export const poolAbi = parseAbi([
  "function getReserves() view returns (uint112, uint112)",
  "function token0() view returns (address)",
  "function token1() view returns (address)",
  "function totalSupply() view returns (uint256)",
  "function addLiquidity(uint256 amount0Desired, uint256 amount1Desired, uint256 amount0Min, uint256 amount1Min, address to, uint256 deadline) returns (uint256 amount0, uint256 amount1, uint256 liquidity)",
  "function removeLiquidity(uint256 liquidity, uint256 amount0Min, uint256 amount1Min, address to, uint256 deadline) returns (uint256 amount0, uint256 amount1)",
  "function quoteExactInput(address tokenIn, uint256 amountIn) view returns (uint256)",
]);

/** Pool events, for the public "Thị trường" feed (decoded from eth_getLogs; nothing is stored off-chain). */
export const poolEventsAbi = parseAbi([
  "event Swap(address indexed tokenIn, uint256 amountIn, uint256 amountOut, address indexed recipient)",
  "event Mint(address indexed sender, address indexed to, uint256 amount0, uint256 amount1, uint256 liquidity)",
  "event Burn(address indexed sender, address indexed to, uint256 amount0, uint256 amount1, uint256 liquidity)",
]);

/** Lab faucet: mints a fixed drip of both lab tokens to `to`. Never exists outside the lab chain. */
export const faucetAbi = parseAbi(["function drip(address to)"]);
