/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Backend API base URL (defaults to the lab port when unset). */
  readonly VITE_BACKEND_URL?: string;
  /** Lab dev wallet: "1"/"true" for the default anvil account, or an explicit 0x address. */
  readonly VITE_DEV_WALLET?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
