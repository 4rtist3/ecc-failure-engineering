import type { Hex } from "viem";

/**
 * Private half of anvil dev account #1 (the key anvil publishes in its dev mnemonic — a public lab
 * key, not a real secret; see ANVIL_DEV_ACCOUNT in wagmi.ts).
 *
 * It lives in its OWN module and wagmi.ts pulls it in with `await import("./anvilDevKey.js")` at the
 * single place that signs with it, so Rollup emits it as a separate lazy chunk: the app's entry chunk
 * (what every visitor downloads, and the only thing the production build loads when VITE_DEV_WALLET
 * is unset) does not contain it, and the chunk is fetched only when the demo wallet actually signs
 * something (an order, a login message, a transaction) (review L11). `apps/dapp/src/bundle.test.ts` asserts that on the built dist.
 */
export const ANVIL_DEV_SECRET: Hex = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
