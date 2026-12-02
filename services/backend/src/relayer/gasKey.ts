import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";

/** Relayer gas key from secretsDir/relayer.key (must not be group/world readable). Never logged. */
export function loadGasAccount(secretsDir: string) {
  const path = join(secretsDir, "relayer.key");
  if (statSync(path).mode & 0o077) throw new Error(`${path} must be mode 0600`);
  return privateKeyToAccount(readFileSync(path, "utf8").trim() as Hex);
}
