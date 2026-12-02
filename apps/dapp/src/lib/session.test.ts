import { describe, expect, it } from "vitest";
import { createSession, wrongChain } from "./session.js";

describe("wrongChain", () => {
  it("flags a mismatched chain", () => {
    expect(wrongChain(1, 31337)).toBe(true);
    expect(wrongChain(31337, 31337)).toBe(false);
    expect(wrongChain(null, 31337)).toBe(true);
  });
});

describe("session", () => {
  it("invalidates pending signature on account change (UI02)", () => {
    const s = createSession();
    s.setPending({ amountIn: 1n }, "0xAAA", 31337);
    s.onAccountChange("0xBBB");
    expect(s.getPending()).toBeNull();
  });

  it("keeps pending when the same account re-emits", () => {
    const s = createSession();
    s.setPending({ amountIn: 1n }, "0xAAA", 31337);
    s.onAccountChange("0xaaa"); // same, different case
    expect(s.getPending()).not.toBeNull();
  });

  it("invalidates pending on chain change", () => {
    const s = createSession();
    s.setPending({ amountIn: 1n }, "0xAAA", 31337);
    s.onChainChange(1);
    expect(s.getPending()).toBeNull();
  });
});
