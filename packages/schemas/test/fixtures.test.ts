import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { validate } from "../src/index.js";

const root = join(import.meta.dirname, "..", "fixtures");

for (const kind of ["valid", "invalid"] as const) {
  describe(`${kind} fixtures`, () => {
    const files = readdirSync(join(root, kind)).filter((f) => f.endsWith(".json"));
    test("directory is not empty", () => expect(files.length).toBeGreaterThan(0));
    for (const file of files) {
      test(file, () => {
        const schema = file.split("__")[0];
        const data = JSON.parse(readFileSync(join(root, kind, file), "utf8"));
        const result = validate(schema, data);
        expect(result.ok, result.errors.join("; ")).toBe(kind === "valid");
      });
    }
  });
}
