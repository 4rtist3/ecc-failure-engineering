import { parseAbi } from "viem";

export const erc20Abi = parseAbi([
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function balanceOf(address) view returns (uint256)",
]);
export const routerAbi = parseAbi(["function nonces(address) view returns (uint256)"]);
export const poolAbi = parseAbi(["function getReserves() view returns (uint112, uint112)"]);
