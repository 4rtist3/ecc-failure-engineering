import { http, createConfig, type CreateConnectorFn, type Storage } from "wagmi";
import { injected } from "wagmi/connectors";
import { labChain } from "./chain.js";

/** storage: pass null in tests (jsdom localStorage needs a file path); undefined uses the default. */
export function createAppConfig(connectors: CreateConnectorFn[] = [injected()], storage?: Storage | null) {
  return createConfig({
    chains: [labChain],
    connectors,
    transports: { [labChain.id]: http() },
    ...(storage !== undefined ? { storage } : {}),
  });
}
