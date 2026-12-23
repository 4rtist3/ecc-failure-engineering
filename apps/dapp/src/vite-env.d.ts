/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Backend API base URL (defaults to the lab port when unset). */
  readonly VITE_BACKEND_URL?: string;
  /** Chain JSON-RPC URL (defaults to the backend's gateway, `<VITE_BACKEND_URL>/rpc`). */
  readonly VITE_RPC_URL?: string;
  /** Demo wallet: "1"/"true" for the default anvil account, "auto" for it only when the browser has no wallet, or an explicit 0x address. */
  readonly VITE_DEV_WALLET?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
