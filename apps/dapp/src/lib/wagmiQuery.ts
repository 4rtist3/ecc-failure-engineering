/** wagmi v2 has no `watch`: re-read a contract view when a new block may have changed it. */
export const POLL = { refetchInterval: 4000 } as const;
