import { createPublicClient, http, parseAbi } from "viem";
import { foundry } from "viem/chains";
import { loadConfig } from "../../src/config.js";

export const cfg = () => loadConfig();
export const publicClient = () => createPublicClient({ chain: foundry, transport: http(loadConfig().rpcUrl) });
export const poolAbi = parseAbi(["function getReserves() view returns (uint112, uint112)"]);
/** Independent ADR 0005 formula (not the contract) for cross-checks. */
export const quote = (a: bigint, rIn: bigint, rOut: bigint) => (a * 997n * rOut) / (rIn * 1000n + a * 997n);
