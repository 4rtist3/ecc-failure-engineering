import { useAccount, useChainId, useConnect, useDisconnect } from "wagmi";
import { labChain } from "./chain.js";
import { ConnectPanel } from "./wallet/ConnectPanel.js";

/** M4 DApp shell: wallet connection gate, then the standard swap + liquidity product flow (UI09).
 * The swap/liquidity panels are wired by the flow containers; this shell owns connection state. */
export function App() {
  const { address, isConnected } = useAccount();
  const chainId = useChainId();
  const { connect, connectors } = useConnect();
  const { disconnect } = useDisconnect();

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
      {isConnected && chainId === labChain.id && (
        <section aria-label="product" data-testid="product-flow">
          <p>Swap và thanh khoản sẵn sàng.</p>
        </section>
      )}
    </main>
  );
}
