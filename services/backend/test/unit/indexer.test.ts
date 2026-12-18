import { describe, expect, test } from "vitest";
import { indexOnce } from "../../src/indexer/scan.js";

/** Transient RPC failures must propagate without treating them as a chain reset. */
describe("indexer checkpoint guard", () => {
  test("rpc_error_does_not_rollback_orders_or_checkpoint", async () => {
    let connected = false;
    const db = {
      query: async () => ({ rows: [{ b: "10", h: "0xabc" }] }),
      connect: async () => {
        connected = true;
        throw new Error("rollback must not run on transient RPC error");
      },
    } as any;
    const client = {
      getBlock: async () => {
        throw new Error("rpc down");
      },
    } as any;
    const cfg = { chainId: 31337, router: "0x0000000000000000000000000000000000000001", deployBlock: 0n } as any;
    await expect(indexOnce({ db, client, cfg, batchSize: 10n })).rejects.toThrow(/rpc down/);
    expect(connected).toBe(false);
  });
});
