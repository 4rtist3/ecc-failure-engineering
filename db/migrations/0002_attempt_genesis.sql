-- Review M3 I2/I3: bind each attempt to the chain it was signed for, and never sign two
-- independent attempts with the same gas nonce on the same chain.
ALTER TABLE transaction_attempts ADD COLUMN genesis_hash text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX transaction_attempts_gas_nonce_once
  ON transaction_attempts (chain_id, genesis_hash, sender, gas_nonce) WHERE replaces_id IS NULL;
