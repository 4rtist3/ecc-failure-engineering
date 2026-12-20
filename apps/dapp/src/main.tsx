import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { WagmiProvider } from "wagmi";
import { App } from "./App.js";
import { createAppConfig, selectConnectors } from "./wagmi.js";
import { initTheme } from "./theme/theme.js";
import "./styles.css";

// Before the first render: a remembered theme must already be on <html>, or the first paint flashes the other palette.
initTheme();

const config = createAppConfig(selectConnectors(import.meta.env));
const queryClient = new QueryClient();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <WagmiProvider config={config}>
      <QueryClientProvider client={queryClient}>
        <App />
      </QueryClientProvider>
    </WagmiProvider>
  </StrictMode>,
);
