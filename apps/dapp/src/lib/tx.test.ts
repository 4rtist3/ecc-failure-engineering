import { describe, expect, it } from "vitest";
import { shortError } from "./tx.js";

describe("shortError", () => {
  it("explains a wallet rejection without a stack trace", () => {
    expect(shortError(new Error("User rejected the request."))).toMatch(/từ chối/i);
    expect(shortError({ shortMessage: "User rejected the request." })).not.toMatch(/at /);
  });
  it("surfaces the contract's revert reason", () => {
    expect(shortError(new Error("execution reverted with custom error 'InvalidNonce()'"))).toMatch(/InvalidNonce/);
  });
  it("truncates long transport errors", () => {
    expect(shortError(new Error("x".repeat(400))).length).toBeLessThanOrEqual(160);
  });
});
