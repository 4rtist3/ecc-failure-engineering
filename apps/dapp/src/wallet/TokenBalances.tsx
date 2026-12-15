import { useReadContract } from "wagmi";
import type { Hex } from "viem";
import { erc20Abi } from "../abis.js";
import { formatUnits } from "../lib/amount.js";
import type { TokenInfo } from "../lib/config.js";
import { POLL } from "../lib/wagmiQuery.js";
import { Card, Stat } from "../ui.js";

export interface TokenBalancesProps { owner: Hex; router: Hex; tokens: [TokenInfo, TokenInfo]; /** no card chrome: the caller already provides the card */ embedded?: boolean }

type Read = { data?: unknown; isError?: boolean };
const text = (token: TokenInfo, r: Read) => (typeof r.data === "bigint" ? formatUnits(r.data, token.decimals) : r.isError ? "—" : "…");

function BalanceCell({ label, token, owner }: { label: string; token: TokenInfo; owner: Hex }) {
  const r = useReadContract({ address: token.address, abi: erc20Abi, functionName: "balanceOf", args: [owner], query: POLL });
  return <Stat label={label} value={text(token, r)} testid={`balance-${token.symbol}`} />;
}

function AllowanceCell({ label, token, owner, spender }: { label: string; token: TokenInfo; owner: Hex; spender: Hex }) {
  const r = useReadContract({ address: token.address, abi: erc20Abi, functionName: "allowance", args: [owner, spender], query: POLL });
  return <Stat label={label} value={text(token, r)} testid={`allowance-${token.symbol}`} />;
}

/** UI01/UI12: token balances and the owner → Router allowance, read from the chain (polled). */
export function TokenBalances({ owner, router, tokens, embedded }: TokenBalancesProps) {
  const [a, b] = tokens;
  const body = (
    <>
      <div className="stats">
        <BalanceCell label={`Số dư ${a.symbol}`} token={a} owner={owner} />
        <BalanceCell label={`Số dư ${b.symbol}`} token={b} owner={owner} />
        <AllowanceCell label={`${a.symbol} → Router`} token={a} owner={owner} spender={router} />
        <AllowanceCell label={`${b.symbol} → Router`} token={b} owner={owner} spender={router} />
      </div>
      {!embedded && <p className="muted">Allowance là quyền chuyển token cho Router, cấp bằng một giao dịch approve riêng. Gas do relayer trả; ví không cần ETH.</p>}
    </>
  );
  if (embedded) return <section aria-label="balances">{body}</section>;
  return (
    <Card label="balances" title="Số dư và allowance">
      {body}
      <p className="muted">Allowance là quyền chuyển token cho Router, cấp bằng một giao dịch approve riêng. Gas do relayer trả; ví không cần ETH.</p>
    </Card>
  );
}
