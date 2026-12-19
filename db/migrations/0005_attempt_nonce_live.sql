-- Review 19/12 (relayer liveness): a gas nonce is reserved only while an attempt at it may still land.
-- `dropped` is written exclusively by `reconcile`, and only when the node does not know the transaction
-- (its nonce is free, or was spent by another transaction). Keeping such a row inside the unique index
-- meant that one order given up after MAX_REBROADCASTS — its nonce never spent — blocked every later
-- order at that nonce until the 7-day prune deleted the rejected order's attempts.
-- The allocation rule in `allocateGasNonce` is unchanged: it still never reuses the nonce of an attempt
-- whose order is unresolved. This index is the backstop for that rule, so it must follow the same
-- definition of "unresolved" (an attempt that is not `dropped`).
DROP INDEX transaction_attempts_gas_nonce_once;
CREATE UNIQUE INDEX transaction_attempts_gas_nonce_once
  ON transaction_attempts (chain_id, genesis_hash, sender, gas_nonce)
  WHERE replaces_id IS NULL AND status <> 'dropped';
