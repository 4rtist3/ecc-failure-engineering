import { describe, expect, it } from "vitest";
import { ANVIL_DEV_ACCOUNT, devWalletAccount } from "./wagmi.js";

describe("devWalletAccount (dev-only mock wallet selector)", () => {
  it("returns null when the flag is unset (production: real injected wallet)", () => {
    expect(devWalletAccount({})).toBeNull();
    expect(devWalletAccount({ VITE_DEV_WALLET: "" })).toBeNull();
  });

  it("uses the default anvil dev account when the flag is '1' or 'true'", () => {
    expect(devWalletAccount({ VITE_DEV_WALLET: "1" })).toBe(ANVIL_DEV_ACCOUNT);
    expect(devWalletAccount({ VITE_DEV_WALLET: "true" })).toBe(ANVIL_DEV_ACCOUNT);
  });

  it("checksums an explicit account address passed in the flag", () => {
    const lower = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc";
    expect(devWalletAccount({ VITE_DEV_WALLET: lower })).toBe("0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC");
  });
});
