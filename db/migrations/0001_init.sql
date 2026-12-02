-- M3 initial schema (spec 01 §6). Only public material; no secrets, no ground truth.
CREATE TABLE orders (
  id            bigserial PRIMARY KEY,
  chain_id      integer     NOT NULL,
  router        text        NOT NULL,
  order_hash    text        NOT NULL,
  owner         text        NOT NULL,
  order_nonce   numeric(78) NOT NULL,
  payload       jsonb       NOT NULL,
  status        text        NOT NULL DEFAULT 'received'
                CHECK (status IN ('received','validated','submitted','pending_unknown','confirmed','reverted','rejected')),
  reason        text,
  tx_hash       text,
  amount_out    numeric(78),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (chain_id, router, order_hash)
);
CREATE INDEX orders_owner_created ON orders (lower(owner), created_at DESC, id DESC);

CREATE TABLE relay_jobs (
  id               bigserial PRIMARY KEY,
  order_id         bigint      NOT NULL REFERENCES orders(id),
  state            text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','leased','done','failed')),
  lease_owner      text,
  lease_expires_at timestamptz,
  retries          integer     NOT NULL DEFAULT 0,
  last_error       text,
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX relay_jobs_one_active ON relay_jobs (order_id) WHERE state IN ('queued','leased');

CREATE TABLE transaction_attempts (
  id          bigserial PRIMARY KEY,
  order_id    bigint      NOT NULL REFERENCES orders(id),
  chain_id    integer     NOT NULL,
  tx_hash     text        NOT NULL,
  gas_nonce   bigint      NOT NULL,
  sender      text        NOT NULL,
  raw_tx      text        NOT NULL,
  status      text        NOT NULL DEFAULT 'signed' CHECK (status IN ('signed','broadcast','mined','dropped')),
  replaces_id bigint REFERENCES transaction_attempts(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (chain_id, tx_hash)
);

CREATE TABLE chain_events (
  id           bigserial PRIMARY KEY,
  chain_id     integer     NOT NULL,
  block_number bigint      NOT NULL,
  block_hash   text        NOT NULL,
  tx_hash      text        NOT NULL,
  log_index    integer     NOT NULL,
  payload      jsonb       NOT NULL,
  orphaned     boolean     NOT NULL DEFAULT false,
  UNIQUE (chain_id, block_hash, tx_hash, log_index)
);

CREATE TABLE indexer_checkpoints (
  chain_id     integer NOT NULL,
  contract     text    NOT NULL,
  block_number bigint  NOT NULL,
  block_hash   text    NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (chain_id, contract)
);

CREATE TABLE key_metadata (
  kid             text PRIMARY KEY,
  purpose         text        NOT NULL,
  public_material jsonb       NOT NULL,
  valid_from      timestamptz NOT NULL,
  retire_after    timestamptz,
  status          text        NOT NULL CHECK (status IN ('active','retiring','retired'))
);
CREATE UNIQUE INDEX key_metadata_one_active ON key_metadata (purpose) WHERE status = 'active';
