import { useState } from "react";
import { faucetAbi } from "../abis.js";
import type { TokenInfo } from "../lib/config.js";
import { shortError } from "../lib/tx.js";
import { useTx } from "../lib/useTx.js";
import type { Hash, Hex } from "viem";
import { Card, Icon, shortAddr } from "../ui.js";

export interface FaucetProps { faucet: Hash; owner: Hex; tokens: [TokenInfo, TokenInfo]; onDripped?: () => void; /** no card chrome: the caller already provides the card */ embedded?: boolean }

type State =
  | { kind: "idle" }
  | { kind: "pending" }
  | { kind: "done"; hash: Hash }
  /** No receipt could be read — or the write failed without proving nothing was sent: the drip may or may not
   *  have happened, so never say "done". */
  | { kind: "unknown"; message: string }
  | { kind: "error"; message: string };

/** Lab faucet: mints a fixed drip of both lab tokens. Only exists on the lab chain. */
export function Faucet({ faucet, owner, tokens, onDripped, embedded }: FaucetProps) {
  const { run } = useTx();
  const [state, setState] = useState<State>({ kind: "idle" });

  async function drip() {
    setState({ kind: "pending" });
    const r = await run({ address: faucet, abi: faucetAbi, functionName: "drip", args: [owner] });
    if (r.ok) { setState({ kind: "done", hash: r.hash }); onDripped?.(); }
    else if (r.receipt === "unknown") setState({ kind: "unknown", message: r.message });
    else setState({ kind: "error", message: r.message });
  }

  const body = (
    <>
      <h3 style={{ marginTop: 0 }}><Icon name="droplet" size={16} /> Faucet lab</h3>
      <p className="muted">Nhận một lượng cố định {tokens[0].symbol} và {tokens[1].symbol} để thử swap. Contract <span className="mono" title={faucet}>{shortAddr(faucet)}</span>.</p>
      <button type="button" className="btn" onClick={drip} disabled={state.kind === "pending"}>
        {state.kind === "pending" ? "Đang chờ receipt…" : "Nhận token lab"}
      </button>
      {state.kind === "done" && <p className="ok" data-testid="faucet-done">Đã nhận token. Tx: <code className="mono wrap">{state.hash}</code></p>}
      {state.kind === "unknown" && <p className="alert" role="alert" data-testid="faucet-unknown">{state.message}</p>}
      {state.kind === "error" && <p className="alert" role="alert" data-testid="faucet-error">{shortError(state.message)}</p>}
    </>
  );
  if (embedded) return <section aria-label="faucet">{body}</section>;
  return <Card label="faucet">{body}</Card>;
}
