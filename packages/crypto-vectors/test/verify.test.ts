import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hashTypedData, type Hex } from "viem";
import { describe, expect, test } from "vitest";
import { recoverStrict } from "../src/strict.js";

const v = JSON.parse(readFileSync(join(import.meta.dirname, "..", "eip712-swap-order.json"), "utf8"));
const message = (o: Record<string, string>) => ({
  ...o,
  amountIn: BigInt(o.amountIn),
  minAmountOut: BigInt(o.minAmountOut),
  nonce: BigInt(o.nonce),
  deadline: BigInt(o.deadline),
});

describe("EIP-712 SwapOrder vectors (TS)", () => {
  test("has 5 cases", () => expect(v.cases).toHaveLength(5));
  for (const c of v.cases) {
    test(c.id, async () => {
      const digest = hashTypedData({ domain: v.domain, types: v.types, primaryType: "SwapOrder", message: message(c.order) });
      expect(digest).toBe(c.digest);
      if (c.expect === "valid") {
        expect(await recoverStrict(digest, c.signature as Hex)).toBe(c.signer);
      } else if (c.expect === "reject_high_s") {
        await expect(recoverStrict(digest, c.signature as Hex)).rejects.toThrow(/high-s/);
      } else if (c.expect === "signer_mismatch") {
        expect(await recoverStrict(digest, c.signature as Hex)).not.toBe(c.signer);
      } else {
        throw new Error(`unknown expect ${c.expect}`);
      }
    });
  }
});
