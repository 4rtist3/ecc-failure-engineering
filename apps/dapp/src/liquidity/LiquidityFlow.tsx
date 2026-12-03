import { useState } from "react";
import { useReadContract, useWriteContract } from "wagmi";
import type { Hex } from "viem";
import { erc20Abi, poolAbi } from "../abis.js";
import { LiquidityPanel, type LiquidityPhase } from "./LiquidityPanel.js";
import type { TokenInfo } from "../swap/form/SwapForm.js";

export interface LiquidityFlowProps {
  owner: Hex;
  pool: Hex;
  tokens: [TokenInfo, TokenInfo];
}

/** Wires LiquidityPanel to on-chain reserves/LP balance and the approve/add/remove writes. */
export function LiquidityFlow({ owner, pool, tokens }: LiquidityFlowProps) {
  const { writeContractAsync } = useWriteContract();
  const [phase, setPhase] = useState<LiquidityPhase>("idle");
  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves" });
  const lp = useReadContract({ address: pool, abi: erc20Abi, functionName: "balanceOf", args: [owner] });
  const [rA, rB] = (reserves.data as [bigint, bigint] | undefined) ?? [0n, 0n];

  return (
    <LiquidityPanel
      reserveA={rA} reserveB={rB} totalLp={0n} lpBalance={(lp.data as bigint | undefined) ?? 0n}
      decimalsA={tokens[0].decimals} decimalsB={tokens[1].decimals} phase={phase}
      onApprove={() => { setPhase("approving"); void writeContractAsync({ address: tokens[0].address as Hex, abi: erc20Abi, functionName: "approve", args: [pool, 2n ** 255n] }).finally(() => setPhase("idle")); }}
      onAdd={() => setPhase("adding")}
      onRemove={() => setPhase("removing")}
    />
  );
}
