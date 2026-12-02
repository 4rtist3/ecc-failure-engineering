/** Wallet session: a signed/pending order is bound to the owner and chain it was built for.
 * Changing account or chain invalidates it (owner/domain would differ) — never reuse the old owner. */

export function wrongChain(current: number | null, expected: number): boolean {
  return current !== expected;
}

export interface Pending<T> { order: T; owner: string; chainId: number; }

export function createSession<T = unknown>() {
  let pending: Pending<T> | null = null;
  let account: string | null = null;
  let chainId: number | null = null;
  return {
    setPending(order: T, owner: string, chain: number) {
      pending = { order, owner, chainId: chain };
      account = owner;
      chainId = chain;
    },
    onAccountChange(addr: string) {
      account = addr;
      if (pending && pending.owner.toLowerCase() !== addr.toLowerCase()) pending = null;
    },
    onChainChange(id: number) {
      chainId = id;
      if (pending && pending.chainId !== id) pending = null;
    },
    getPending(): Pending<T> | null {
      return pending;
    },
    get account() { return account; },
    get chainId() { return chainId; },
  };
}
