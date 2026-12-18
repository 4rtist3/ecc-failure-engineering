import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULT_DATABASE_URL } from "./db/pool.js";
import { loadFaults, type FaultParams, type Profile } from "./faults.js";

export const REPO_ROOT = join(import.meta.dirname, "..", "..", "..");

export interface TokenInfo {
  address: `0x${string}`;
  symbol: string;
  decimals: number;
}

export type { Profile };
const PROFILES: Profile[] = ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"];

export interface AppConfig {
  chainId: number;
  /** Deployment profile: selects the DB schema/secret dir AND, through `faults`, which controls
   * the receiver / verifier actually run. The profile is fixed at process start; nothing in the
   * API can change it. */
  profile: Profile;
  /** Fault parameters of deploy/profiles/<profile>.yaml — the same file the lab tracks read. */
  faults: FaultParams;
  rpcUrl: string;
  databaseUrl: string;
  /** Root of this profile's secrets: runtime/secrets/<profile> unless SECRETS_DIR overrides it
   * (compose mounts each service's own subset of that directory at /secrets). */
  secretsDir: string;
  router: `0x${string}`;
  pool: `0x${string}`;
  faucet: `0x${string}`;
  tokenA: TokenInfo;
  tokenB: TokenInfo;
  deployBlock: bigint;
  genesisHash: `0x${string}`;
}

/** Read the M2 deployment manifest plus environment. */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const manifestPath = env.DEPLOYMENT_MANIFEST ?? join(REPO_ROOT, "deployments", "31337.json");
  const m = JSON.parse(readFileSync(manifestPath, "utf8"));
  const tok = (t: any): TokenInfo => ({ address: t.address, symbol: t.symbol, decimals: Number(t.decimals) });
  const rawProfile = env.SWAP_PROFILE ?? "standard";
  if (!PROFILES.includes(rawProfile as Profile)) {
    throw new Error(`SWAP_PROFILE must be one of ${PROFILES.join(", ")}; got ${JSON.stringify(rawProfile)}`);
  }
  return {
    chainId: Number(m.chainId),
    profile: rawProfile as Profile,
    // Fails fast at startup when the profile file is missing, inconsistent, or lies about
    // disabled_controls — a mislabelled environment must never come up.
    faults: loadFaults(rawProfile as Profile, env.PROFILES_DIR),
    rpcUrl: env.RPC_URL ?? "http://127.0.0.1:8545",
    databaseUrl: env.DATABASE_URL ?? DEFAULT_DATABASE_URL,
    // `||` on purpose: an empty SECRETS_DIR (e.g. `SECRETS_DIR=` in an env file) must not silently
    // resolve keys against the process cwd — it falls back to this profile's own directory.
    secretsDir: env.SECRETS_DIR || join(REPO_ROOT, "runtime", "secrets", rawProfile),
    router: m.router,
    pool: m.pool,
    faucet: m.faucet,
    tokenA: tok(m.tokenA),
    tokenB: tok(m.tokenB),
    deployBlock: BigInt(m.deployBlock ?? 0),
    genesisHash: m.genesisHash,
  };
}
