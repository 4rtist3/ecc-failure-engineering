import { useState } from "react";
import { useReadContract } from "wagmi";
import { POLL } from "../lib/wagmiQuery.js";
import type { Hex } from "viem";
import { erc20Abi, poolAbi } from "../abis.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { addArgs, poolOrder, removeArgs } from "../lib/liquidity.js";
import { useTx } from "../lib/useTx.js";
import type { TxResult } from "../lib/tx.js";
import { LiquidityPanel, type LiquidityPhase } from "./LiquidityPanel.js";

export interface LiquidityFlowProps {
  owner: Hex;
  config: AppConfig;
  onDone?: () => void;
}

const big = (v: unknown): bigint | undefined => (typeof v === "bigint" ? v : undefined);

/** Wires LiquidityPanel to on-chain reserves/LP balance and the real pool writes:
 * approve BOTH tokens for the exact amounts (two txs), then addLiquidity/removeLiquidity with
 * min amounts (1% slippage) and an on-chain deadline. */
export function LiquidityFlow({ owner, config, onDone }: LiquidityFlowProps) {
  const { pool, tokenA, tokenB } = config;
  const { run, deadline } = useTx();
  const [phase, setPhase] = useState<LiquidityPhase>("idle");
  const [error, setError] = useState<string | null>(null);
  const [txHashes, setTxHashes] = useState<string[]>([]);

  const reserves = useReadContract({ address: pool, abi: poolAbi, functionName: "getReserves", query: POLL });
  const token0 = useReadContract({ address: pool, abi: poolAbi, functionName: "token0" });
  const supply = useReadContract({ address: pool, abi: poolAbi, functionName: "totalSupply", query: POLL });
  const lp = useReadContract({ address: pool, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  const balA = useReadContract({ address: tokenA.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  const balB = useReadContract({ address: tokenB.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  const alwA = useReadContract({ address: tokenA.address, abi: erc20Abi, functionName: "allowance", args: [owner, pool], query: POLL });
  const alwB = useReadContract({ address: tokenB.address, abi: erc20Abi, functionName: "allowance", args: [owner, pool], query: POLL });

  // Read A/B directly (the address never changes), then present them in the pool's token0/token1 order.
  const aFirst = poolOrder(typeof token0.data === "string" ? token0.data : undefined, [tokenA, tokenB] as [TokenInfo, TokenInfo])[0].address === tokenA.address;
  const bal = aFirst ? [big(balA.data), big(balB.data)] : [big(balB.data), big(balA.data)];
  const alw = aFirst ? [big(alwA.data), big(alwB.data)] : [big(alwB.data), big(alwA.data)];
  const ordered: [TokenInfo, TokenInfo] = aFirst ? [tokenA, tokenB] : [tokenB, tokenA];
  const [t0, t1] = ordered;
  const r = reserves.data as [bigint, bigint] | undefined;
  const total = big(supply.data) ?? 0n;

  const settle = (label: LiquidityPhase, res: TxResult): boolean => {
    if (!res.ok) { setPhase("error"); setError(res.message); return false; }
    setTxHashes((h) => [...h, res.hash]);
    setPhase(label);
    if (label === "done") onDone?.();
    return true;
  };

  async function onApprove(amount0: bigint, amount1: bigint) {
    setError(null);
    setTxHashes([]);
    const steps: [TokenInfo, bigint][] = [[t0, amount0], [t1, amount1]];
    for (const [tok, amt] of steps) {
      setPhase("approving");
      const ok = settle("approving", await run({ address: tok.address, abi: erc20Abi, functionName: "approve", args: [pool, amt] }));
      if (!ok) return;
    }
    setPhase("idle");
  }

  async function onAdd(amount0: bigint, amount1: bigint) {
    setError(null);
    setTxHashes([]);
    setPhase("adding");
    const args = addArgs(amount0, amount1, owner, await deadline());
    settle("done", await run({ address: pool, abi: poolAbi, functionName: "addLiquidity", args: [...args] }));
  }

  async function onRemove(lpToBurn: bigint) {
    setError(null);
    setTxHashes([]);
    setPhase("removing");
    const [r0, r1] = r ?? [0n, 0n];
    const args = removeArgs(lpToBurn, r0, r1, total, owner, await deadline());
    settle("done", await run({ address: pool, abi: poolAbi, functionName: "removeLiquidity", args: [...args] }));
  }

  return (
    <section className="card" aria-label="liquidity-flow">
      <h2>Thanh khoản</h2>
      <p className="muted">Pool là constant-product 3/1000; LP token chính là pool. Approve hai token đúng lượng, min amount rào 1% trượt giá, deadline 10 phút.</p>
      <LiquidityPanel
        symbols={[t0.symbol, t1.symbol]}
        reserveA={r ? r[0] : 0n} reserveB={r ? r[1] : 0n}
        totalLp={total} lpBalance={big(lp.data) ?? 0n}
        decimalsA={t0.decimals} decimalsB={t1.decimals}
        balanceA={bal[0]} balanceB={bal[1]} allowanceA={alw[0]} allowanceB={alw[1]}
        phase={phase} error={error ?? undefined} txHashes={txHashes}
        onApprove={(a, b) => void onApprove(a, b)} onAdd={(a, b) => void onAdd(a, b)} onRemove={(l) => void onRemove(l)}
      />
    </section>
  );
}
