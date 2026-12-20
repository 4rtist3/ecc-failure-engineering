import { describe, expect, it } from "vitest";
import { buildDomain, buildOrder, deadlineLabel, orderDigest, resolveRecipient } from "./order.js";

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const ROUTER = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as const;
const OTHER_ROUTER = "0x0000000000000000000000000000000000000abc" as const;

describe("recipient + deadline display", () => {
  it("defaults the recipient to the owner and checksums an explicit address", () => {
    expect(resolveRecipient("", OWNER)).toEqual({ ok: true, recipient: OWNER });
    expect(resolveRecipient("  ", OWNER)).toEqual({ ok: true, recipient: OWNER });
    expect(resolveRecipient("0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc", OWNER))
      .toEqual({ ok: true, recipient: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC" });
  });
  it("rejects an invalid recipient before any signing", () => {
    expect(resolveRecipient("alice", OWNER)).toMatchObject({ ok: false });
    expect(resolveRecipient("0x1234", OWNER)).toMatchObject({ ok: false });
  });
  it("14B-61: refuses the zero address, which the backend rejects with `zero_recipient`", () => {
    for (const zero of ["0x0000000000000000000000000000000000000000", "0X0000000000000000000000000000000000000000", "  0x0000000000000000000000000000000000000000  "]) {
      expect(resolveRecipient(zero, OWNER)).toMatchObject({ ok: false });
    }
    // …and a non-zero address that merely starts with zeros is still fine.
    expect(resolveRecipient("0x0000000000000000000000000000000000000001", OWNER))
      .toEqual({ ok: true, recipient: "0x0000000000000000000000000000000000000001" });
  });
  it("shows the on-chain deadline in UTC", () => {
    expect(deadlineLabel(1844827200n)).toBe("2028-06-17 04:00 UTC"); // fixed instant, no locale drift
  });
});

describe("EIP-712 domain separation (14B-121)", () => {
  const order = buildOrder({
    owner: OWNER, tokenIn: "0x1111111111111111111111111111111111111111", tokenOut: "0x2222222222222222222222222222222222222222",
    amountIn: "1000000000000000000", minAmountOut: "1990000", recipient: OWNER, nonce: "7", deadline: "1844827200",
  });

  it("the same order under another chainId or another router is a DIFFERENT digest", () => {
    const ours = orderDigest(buildDomain(31337, ROUTER), order);
    expect(ours).toMatch(/^0x[0-9a-f]{64}$/);
    expect(orderDigest(buildDomain(31337, ROUTER), order)).toBe(ours); // deterministic
    expect(orderDigest(buildDomain(1, ROUTER), order)).not.toBe(ours); // replayed on another chain
    expect(orderDigest(buildDomain(31337, OTHER_ROUTER), order)).not.toBe(ours); // replayed on another router
  });

  it("the domain itself pins name, version, chainId and verifyingContract", () => {
    expect(buildDomain(31337, ROUTER)).toEqual({
      name: "ECCLabSwapRouter", version: "1", chainId: 31337, verifyingContract: ROUTER,
    });
    // …and every signed field is part of the digest.
    expect(orderDigest(buildDomain(31337, ROUTER), { ...order, nonce: 8n })).not.toBe(orderDigest(buildDomain(31337, ROUTER), order));
    expect(orderDigest(buildDomain(31337, ROUTER), { ...order, recipient: ROUTER })).not.toBe(orderDigest(buildDomain(31337, ROUTER), order));
  });
});
