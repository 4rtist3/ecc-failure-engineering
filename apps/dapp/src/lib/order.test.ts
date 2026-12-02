import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildDomain, buildOrder, orderDigest, toPayload } from "./order.js";

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../packages/crypto-vectors/eip712-swap-order.json"), "utf8"),
);

describe("orderDigest", () => {
  it("matches the golden EIP-712 vector", () => {
    const c = vectors.cases[0];
    const domain = buildDomain(vectors.domain.chainId, vectors.domain.verifyingContract);
    expect(orderDigest(domain, buildOrder(c.order))).toBe(c.digest);
  });
});

describe("toPayload", () => {
  it("serializes uint fields as decimal strings", () => {
    const p = toPayload(buildOrder(vectors.cases[0].order), "0xabc");
    expect(p.schemaVersion).toBe(1);
    expect(p.order.amountIn).toBe("1000");
    expect(typeof p.order.nonce).toBe("string");
  });
});
