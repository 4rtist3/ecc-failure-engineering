import { useEffect, useState } from "react";
import { useAccount, useChainId, useConnect, useDisconnect } from "wagmi";
import type { Hex } from "viem";
import { BACKEND_URL, labChain } from "./chain.js";
import { ConnectPanel } from "./wallet/ConnectPanel.js";
import { SwapFlow } from "./swap/SwapFlow.js";
import { LiquidityFlow } from "./liquidity/LiquidityFlow.js";
import type { TokenInfo } from "./swap/form/SwapForm.js";

interface AppConfig { chainId: number; router: Hex; pool: Hex; tokenA: TokenInfo; tokenB: TokenInfo; }

/** M4 DApp shell: wallet gate, then the assembled swap + liquidity product flow (UI09). */
export function App() {
  const { address, isConnected } = useAccount();
  const chainId = useChainId();
  const { connect, connectors } = useConnect();
  const { disconnect } = useDisconnect();
  const [config, setConfig] = useState<AppConfig | null>(null);

  useEffect(() => {
    fetch(`${BACKEND_URL}/config`).then((r) => r.json()).then(setConfig).catch(() => {});
  }, []);

  const ready = isConnected && chainId === labChain.id && config;

  return (
    <main>
      <h1>ECC Lab Swap</h1>
      <ConnectPanel
        address={address}
        chainId={isConnected ? chainId : undefined}
        expectedChainId={labChain.id}
        onConnect={() => connect({ connector: connectors[0] })}
        onDisconnect={() => disconnect()}
      />
      {ready && (
        <section aria-label="product" data-testid="product-flow">
          <SwapFlow owner={address!} chainId={config.chainId} router={config.router}
                    tokens={[config.tokenA, config.tokenB]} />
          <LiquidityFlow owner={address!} pool={config.pool} tokens={[config.tokenA, config.tokenB]} />
        </section>
      )}
    </main>
  );
}
