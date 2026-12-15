/** /config contract of the backend (services/backend/src/api/routes/config.ts). Validated before use:
 * a half-loaded or wrong manifest must show an error, not a broken swap form. */
import { getAddress, isAddress, type Hex } from "viem";

export type FaultProfile = "D_missing_validation" | "E_nonce_bias" | "F_vulnerable_build" | "G_weak_policy";
export type Profile = "standard" | "fixed" | FaultProfile;
export const PROFILES: Profile[] = ["standard", "fixed", "D_missing_validation", "E_nonce_bias", "F_vulnerable_build", "G_weak_policy"];
/** One fault profile per track — each switches exactly ONE control off (mirror of lab/cycle.py PROFILE_TRACK). */
export const FAULT_PROFILE_BY_TRACK: Record<string, FaultProfile> = {
  D: "D_missing_validation", E: "E_nonce_bias", F: "F_vulnerable_build", G: "G_weak_policy",
};
const FAULT_PROFILES = new Set<string>(Object.values(FAULT_PROFILE_BY_TRACK));
/** True for a profile with a lab fault switched on (everything except standard / fixed / cycle). */
export const isFaultProfile = (p: string): boolean => FAULT_PROFILES.has(p);

export interface TokenInfo { address: Hex; symbol: string; decimals: number }

export interface AppConfig {
  chainId: number;
  profile: Profile;
  router: Hex;
  pool: Hex;
  faucet: Hex;
  tokenA: TokenInfo;
  tokenB: TokenInfo;
}

export class ConfigError extends Error {}

const addr = (v: unknown): Hex | null => (typeof v === "string" && isAddress(v, { strict: false }) ? getAddress(v) : null);

export function parseConfig(b: unknown): AppConfig {
  const o = (b ?? {}) as Record<string, unknown>;
  const token = (t: unknown): TokenInfo | null => {
    const x = (t ?? {}) as Record<string, unknown>;
    const a = addr(x.address);
    return a && Number.isInteger(x.decimals) && (x.decimals as number) >= 0 && (x.decimals as number) <= 36
      ? { address: a, symbol: String(x.symbol ?? a), decimals: x.decimals as number }
      : null;
  };
  const chainId = o.chainId;
  const profile = PROFILES.includes(o.profile as Profile) ? (o.profile as Profile) : null;
  const router = addr(o.router), pool = addr(o.pool), faucet = addr(o.faucet);
  const tokenA = token(o.tokenA), tokenB = token(o.tokenB);
  if (!Number.isInteger(chainId) || !profile || !router || !pool || !faucet || !tokenA || !tokenB) {
    throw new ConfigError("Phản hồi /config không hợp lệ (thiếu chainId/profile/router/pool/faucet/token)");
  }
  if (tokenA.address.toLowerCase() === tokenB.address.toLowerCase()) throw new ConfigError("tokenA và tokenB trùng địa chỉ");
  return { chainId: chainId as number, profile, router, pool, faucet, tokenA, tokenB };
}

export async function fetchConfig(baseUrl: string, signal?: AbortSignal): Promise<AppConfig> {
  const res = await fetch(`${baseUrl}/config`, { signal });
  if (!res.ok) throw new ConfigError(`/config trả HTTP ${res.status}`);
  return parseConfig(await res.json());
}
