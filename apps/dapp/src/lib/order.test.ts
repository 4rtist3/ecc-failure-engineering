import { describe, expect, it } from "vitest";
import { deadlineLabel, resolveRecipient } from "./order.js";

const OWNER = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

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
  it("shows the on-chain deadline in UTC", () => {
    expect(deadlineLabel(1844827200n)).toBe("2028-06-17 04:00 UTC"); // fixed instant, no locale drift
  });
});
