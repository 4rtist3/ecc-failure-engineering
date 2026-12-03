import { readFileSync } from "node:fs";
import { join } from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const root = join(import.meta.dirname, "..");
const FILES: Record<string, string> = {
  "swap-order": "order/swap-order.schema.json",
  "order-payload": "envelope/order-payload.schema.json",
  "run-manifest": "run/run-manifest.schema.json",
  "evidence-artifact": "evidence/evidence-artifact.schema.json",
  "corpus-registry": "corpus/corpus-registry.schema.json",
  "cve-dossier": "cve/cve-dossier.schema.json",
};

const ajv = new Ajv2020.default({ allErrors: true, strict: true });
addFormats.default(ajv);
ajv.addFormat("uint256", {
  type: "string",
  validate: (s: string) => /^(0|[1-9][0-9]{0,77})$/.test(s) && BigInt(s) < 1n << 256n,
});
for (const file of Object.values(FILES)) {
  ajv.addSchema(JSON.parse(readFileSync(join(root, file), "utf8")));
}

export type SchemaName = keyof typeof FILES;

export function validate(schemaName: string, data: unknown): { ok: boolean; errors: string[] } {
  const file = FILES[schemaName];
  if (!file) throw new Error(`unknown schema: ${schemaName}`);
  const id = `https://ecclab.local/schemas/${schemaName}.json`;
  const check = ajv.getSchema(id);
  if (!check) throw new Error(`schema not registered: ${id}`);
  const ok = check(data) as boolean;
  return { ok, errors: (check.errors ?? []).map((e) => `${e.instancePath} ${e.message}`) };
}
