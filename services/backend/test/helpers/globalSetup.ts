import { execFileSync } from "node:child_process";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..", "..", "..", "..");

/** Integration prerequisite: a freshly reset anvil chain (deploy + seed). Postgres is checked in freshDb(). */
export default async function setup() {
  execFileSync("bash", [join(ROOT, "scripts/chain/reset.sh")], { stdio: "ignore" });
  return () => execFileSync("bash", [join(ROOT, "scripts/chain/down.sh")], { stdio: "ignore" });
}
