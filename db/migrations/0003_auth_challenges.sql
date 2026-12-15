-- Task 5: single-use wallet-login challenges (one outstanding challenge per address, short TTL).
CREATE TABLE auth_challenges (
  address text   PRIMARY KEY,
  nonce   text   NOT NULL,
  exp     bigint NOT NULL  -- unix seconds
);
