import { describe, expect, test } from "vitest";
import { reconcile } from "../../src/relayer/reconcile.js";

const GENESIS = "0x" + "9".repeat(64);
const cfg: any = { genesisHash: GENESIS, router: "0x" + "1".repeat(40) };
const rpc: any = { getGenesisHash: async () => GENESIS };
const payload = (nonce: number) => ({ order: { owner: "0x" + "2".repeat(40), nonce: String(nonce), deadline: "9999999999" } });

/** Minimal SQL-dispatching fake: only the statements reconcile issues for `received` orders. */
function fakeDb(rows: { id: number; ageSecs: number; status: string; payload: unknown }[]) {
  const log: { sql: string; params: unknown[] }[] = [];
  const db: any = {
    log,
    async query(sql: string, params: unknown[] = []) {
      log.push({ sql, params });
      if (/FROM orders\s+WHERE status = 'received'/.test(sql)) {
        const stuck = rows.filter((r) => r.status === "received" && r.ageSecs > (params[0] as number));
        return { rows: stuck.map((r) => ({ id: r.id, payload: r.payload })), rowCount: stuck.length };
      }
      if (/UPDATE orders SET status/.test(sql)) {
        const r = rows.find((x) => x.id === params[0] && (params[1] as string[]).includes(x.status));
        if (r) r.status = params[2] as string;
        return { rows: [], rowCount: r ? 1 : 0 };
      }
      if (/FROM transaction_attempts|JOIN LATERAL/.test(sql)) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 0 };
    },
  };
  return db;
}
const client = (onchainNonce: bigint, ts = 100n) => ({ getBlock: async () => ({ timestamp: ts }), readContract: async () => onchainNonce }) as any;

describe("reconcile re-visits stuck received orders", () => {
  test("reconcile_revisits_stuck_received", async () => {
    const rows = [
      { id: 1, ageSecs: 120, status: "received", payload: payload(5) }, // stuck
      { id: 2, ageSecs: 3, status: "received", payload: payload(5) }, // fresh: the API request may still be running
    ];
    const db = fakeDb(rows);
    const changed = await reconcile({ db, rpc, cfg, client: client(5n), stuckReceivedSecs: 30 });
    expect(changed).toBe(1);
    expect(rows.find((r) => r.id === 1)!.status).toBe("validated");
    expect(rows.find((r) => r.id === 2)!.status).toBe("received");
    expect(db.log.some((l: any) => /INSERT INTO relay_jobs/.test(l.sql) && l.params[0] === 1)).toBe(true);
    expect(db.log.some((l: any) => /INSERT INTO relay_jobs/.test(l.sql) && l.params[0] === 2)).toBe(false);
  });

  test("stuck_received_with_stale_nonce_is_rejected", async () => {
    const rows = [{ id: 1, ageSecs: 120, status: "received", payload: payload(5) }];
    await reconcile({ db: fakeDb(rows), rpc, cfg, client: client(6n), stuckReceivedSecs: 30 });
    expect(rows[0].status).toBe("rejected");
  });

  test("stuck_received_stays_received_and_is_retouched_when_rpc_still_down", async () => {
    const rows = [{ id: 1, ageSecs: 120, status: "received", payload: payload(5) }];
    const db = fakeDb(rows);
    const down: any = { getBlock: async () => { throw new Error("rpc"); }, readContract: async () => 0n };
    expect(await reconcile({ db, rpc, cfg, client: down, stuckReceivedSecs: 30 })).toBe(0);
    expect(rows[0].status).toBe("received");
    expect(db.log.some((l: any) => /UPDATE orders SET updated_at = now\(\)/.test(l.sql))).toBe(true);
  });
});

describe("reconcile writes attempts only when the order really moves", () => {
  test("a receipt for an order that is no longer settleable leaves every attempt untouched", async () => {
    const TX = "0x" + "7".repeat(64);
    const log: string[] = [];
    const db: any = {
      async query(sql: string) {
        log.push(sql);
        if (/FROM orders o JOIN LATERAL/.test(sql)) {
          return {
            rowCount: 1,
            rows: [{
              id: 1, payload: payload(5), attemptId: 9, txHash: TX, raw: "0x02", gasNonce: 3,
              genesis: GENESIS.toLowerCase(), rebroadcasts: 0, gasPrice: "1", olderHashes: [],
            }],
          };
        }
        return { rows: [], rowCount: 0 }; // the transition matches nothing: the order is already terminal
      },
    };
    const withReceipt: any = { ...rpc, getTransactionReceipt: async () => ({ status: "success", amountOut: 1n }) };
    expect(await reconcile({ db, rpc: withReceipt, cfg })).toBe(0);
    // Marking an attempt `dropped` releases its gas nonce in the unique index: that must never happen for an
    // order that did not move.
    expect(log.some((sql) => /UPDATE transaction_attempts/.test(sql))).toBe(false);
    expect(log.filter((sql) => sql === "BEGIN" || sql === "COMMIT")).toEqual(["BEGIN", "COMMIT"]);
  });

  test("a spent gas nonce on an order that is no longer settleable leaves every attempt untouched", async () => {
    const TX = "0x" + "8".repeat(64);
    const log: string[] = [];
    const db: any = {
      async query(sql: string) {
        log.push(sql);
        if (/FROM orders o JOIN LATERAL/.test(sql)) {
          return {
            rowCount: 1,
            rows: [{
              id: 1, payload: payload(5), attemptId: 9, txHash: TX, raw: "0x02", gasNonce: 3,
              genesis: GENESIS.toLowerCase(), rebroadcasts: 0, gasPrice: "1", olderHashes: [],
            }],
          };
        }
        return { rows: [], rowCount: 0 }; // the transition matches nothing: the order is already terminal
      },
    };
    // No receipt, not in the mempool, and the gas nonce already spent by another transaction: nothing this order
    // signed can ever land, so reconcile gives up — but only if the order really moves.
    const spentNonce: any = {
      ...rpc,
      getTransactionReceipt: async () => null,
      isKnownTransaction: async () => false,
      getTransactionCount: async () => 4,
    };
    expect(await reconcile({ db, rpc: spentNonce, cfg })).toBe(0);
    expect(log.some((sql) => /UPDATE transaction_attempts/.test(sql))).toBe(false);
  });
});
