import { useState } from "react";
import { useReadContract } from "wagmi";
import { POLL } from "../lib/wagmiQuery.js";
import type { Hex } from "viem";
import { erc20Abi, poolAbi } from "../abis.js";
import type { AppConfig, TokenInfo } from "../lib/config.js";
import { addArgs, poolOrderStrict, removeArgs } from "../lib/liquidity.js";
import { useTx } from "../lib/useTx.js";
import { shortError, type TxResult } from "../lib/tx.js";
import { LiquidityPanel, type LiquidityPhase } from "./LiquidityPanel.js";

export interface LiquidityFlowProps {
  owner: Hex;
  config: AppConfig;
  onDone?: () => void;
}

const big = (v: unknown): bigint | undefined => (typeof v === "bigint" ? v : undefined);

const ORDER_UNKNOWN = "Chưa đọc được thứ tự token của pool (token0) — không gửi lệnh để không approve nhầm token.";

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
  // 14B-54: the order is NOT guessed — while token0 is unknown nothing may be approved, added or removed, because
  // the amounts would belong to the wrong token.
  const strict = poolOrderStrict(typeof token0.data === "string" ? token0.data : undefined, [tokenA, tokenB] as [TokenInfo, TokenInfo]);
  const orderKnown = strict !== null;
  const ordered: [TokenInfo, TokenInfo] = strict ?? [tokenA, tokenB];
  const aFirst = ordered[0].address === tokenA.address;
  const bal = aFirst ? [big(balA.data), big(balB.data)] : [big(balB.data), big(balA.data)];
  const alw = aFirst ? [big(alwA.data), big(alwB.data)] : [big(alwB.data), big(alwA.data)];
  const [t0, t1] = ordered;
  // M09: undefined means "not read yet"; only a real read may become the input of a remove.
  const r = reserves.data as [bigint, bigint] | undefined;
  const total = big(supply.data);
  const lpBalance = big(lp.data);

  /** `ok` only means a receipt with status success; a broadcast-but-unknown receipt keeps its hash and stays an error. */
  const settle = (label: LiquidityPhase, res: TxResult): boolean => {
    if (!res.ok) {
      setPhase("error");
      setError(res.message);
      if (res.hash) setTxHashes((h) => [...h, res.hash as string]);
      return false;
    }
    setTxHashes((h) => [...h, res.hash]);
    setPhase(label);
    if (label === "done") onDone?.();
    return true;
  };

  async function onApprove(amount0: bigint, amount1: bigint) {
    if (!orderKnown) { setPhase("error"); setError(ORDER_UNKNOWN); return; }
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
    if (!orderKnown) { setPhase("error"); setError(ORDER_UNKNOWN); return; }
    setError(null);
    setTxHashes([]);
    setPhase("adding");
    try {
      const args = addArgs(amount0, amount1, owner, await deadline());
      settle("done", await run({ address: pool, abi: poolAbi, functionName: "addLiquidity", args: [...args] }));
    } catch (e) {
      // A preparation failure (RPC down while reading the deadline) must not leave the flow busy forever.
      setPhase("error");
      setError(`Không chuẩn bị được lệnh thêm thanh khoản: ${shortError(e)}`);
    }
  }

  async function onRemove(lpToBurn: bigint) {
    if (!r || total === undefined || lpBalance === undefined || !orderKnown) {
      setPhase("error");
      setError("Chưa đọc đủ dữ liệu pool (reserve / tổng cung LP / thứ tự token) — không gửi lệnh rút để không mất mức bảo vệ trượt giá.");
      return;
    }
    setError(null);
    setTxHashes([]);
    setPhase("removing");
    try {
      const args = removeArgs(lpToBurn, r[0], r[1], total, owner, await deadline());
      settle("done", await run({ address: pool, abi: poolAbi, functionName: "removeLiquidity", args: [...args] }));
    } catch (e) {
      setPhase("error");
      setError(`Không chuẩn bị được lệnh rút: ${shortError(e)}`);
    }
  }

  return (
    <section className="card" aria-label="liquidity-flow">
      <h2>Thanh khoản</h2>
      <p className="muted">Pool là constant-product 3/1000; LP token chính là pool. Approve hai token đúng lượng, min amount rào 1% trượt giá, deadline 10 phút.</p>
      <LiquidityPanel
        symbols={[t0.symbol, t1.symbol]}
        reserveA={r ? r[0] : undefined} reserveB={r ? r[1] : undefined}
        totalLp={total} lpBalance={lpBalance}
        decimalsA={t0.decimals} decimalsB={t1.decimals}
        balanceA={bal[0]} balanceB={bal[1]} allowanceA={alw[0]} allowanceB={alw[1]}
        orderReady={orderKnown}
        phase={phase} error={error ?? undefined} txHashes={txHashes}
        onApprove={(a, b) => void onApprove(a, b)} onAdd={(a, b) => void onAdd(a, b)} onRemove={(l) => void onRemove(l)}
      />
    </section>
  );
}
