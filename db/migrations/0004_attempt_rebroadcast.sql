-- M4: bound relayer re-broadcasts and bump the fee on every replacement attempt.
-- `rebroadcasts` is the length of this attempt's replacement chain (0 = the original signing), so the
-- relayer can stop after a fixed number of tries instead of re-sending the same raw tx forever.
-- `gas_price` records the fee the stored raw tx was signed with, so the next replacement starts from
-- the fee actually paid instead of guessing. `replaces_id` (0001) already links the chain and already
-- exempts a replacement from transaction_attempts_gas_nonce_once (0002), which is what lets a
-- replacement reuse the gas nonce it replaces.
ALTER TABLE transaction_attempts ADD COLUMN rebroadcasts integer NOT NULL DEFAULT 0;
ALTER TABLE transaction_attempts ADD COLUMN gas_price numeric(78);
