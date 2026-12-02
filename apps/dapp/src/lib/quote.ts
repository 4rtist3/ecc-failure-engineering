/** Quote client with a staleness guard: a response is applied only if no newer request was
 * started before it resolved, so an out-of-order (slow) response never overwrites a newer one. */

export interface QuoteResult {
  amountOut: bigint;
  blockNumber: bigint;
}

interface RawQuote {
  amountOut: string;
  blockNumber: string;
}

export function createQuoter<P>(fetchFn: (params: P) => Promise<RawQuote>) {
  let seq = 0;
  return {
    async request(params: P): Promise<QuoteResult | null> {
      const mine = ++seq;
      const raw = await fetchFn(params);
      if (mine !== seq) return null; // a newer request was started → this one is stale
      return { amountOut: BigInt(raw.amountOut), blockNumber: BigInt(raw.blockNumber) };
    },
  };
}
