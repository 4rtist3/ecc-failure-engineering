# M3 — Backend: JWE → relay → receipt → indexer: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Backend TypeScript nhận order trong JWE, xác minh, lưu idempotent vào PostgreSQL, relayer gửi `executeSwap` có journal phục hồi, indexer dựng trạng thái từ event; CLI gửi được một order end-to-end tới lịch sử.

**Architecture:** Một package `services/backend` (spec 01 §1.1: API và worker cùng codebase) với các entrypoint `api`, `relayer`, `indexer`, `cli`. PostgreSQL 16 trong Docker (`deploy/compose/db.yml`, `127.0.0.1:55432`). Chain là anvil + deployment manifest của M2. Mọi test tích hợp dùng Postgres thật (schema riêng mỗi file test) và anvil thật (`scripts/chain/reset.sh` trong vitest globalSetup).

**Tech Stack:** Node 22+, TypeScript, Fastify 5, viem 2, jose 6, pg 8, vitest 3; schema từ `packages/schemas`; `recoverStrict` từ `packages/crypto-vectors`.

**Spec:** [01 Đặc tả](../../../proposal/docs/ke_hoach_chi_tiet/01_DAC_TA_HE_THONG.md) §3, §5, §5.1, §6; [03 Kiểm thử](../../../proposal/docs/ke_hoach_chi_tiet/03_KIEM_THU_VA_NGHIEM_THU.md) §3 (API01–API15), §4 (OPS01–OPS10); ADR [0003](../adr/0003-jwe-envelope.md), [0004](../adr/0004-order-nonce.md); gói C01–C10.

## Global Constraints

- JWE Compact: `alg = ECDH-ES`, `enc = A256GCM`, `epk.crv = P-256`, `kid` bắt buộc, `typ = "ecclab-order+jwe"`, không `zip`; giới hạn body 16 KiB trước khi decode.
- Payload theo `order-payload.schema.json`; số là chuỗi thập phân, uint256 ≤ 2^256−1.
- Trạng thái order: `received → validated → submitted → confirmed | reverted`, `pending_unknown` (từ validated/submitted), `rejected` (trước relay). Chuyển trạng thái chỉ qua `UPDATE … WHERE status = ANY(allowed_from)`.
- Error response: `{requestId, code, message}`; code ∈ `INVALID_REQUEST, ENVELOPE_REJECTED, ORDER_REJECTED, RATE_LIMITED, NOT_FOUND, TEMPORARILY_UNAVAILABLE`. Lỗi JWE (tag, kid, epk, alg) đều trả cùng `ENVELOPE_REJECTED` + cùng message.
- POST /orders thành công trả **202** `{orderHash, status}` — không phải swap thành công.
- Tên biến: `orderNonce` (Router), `gasNonce` (relayer tx), `iv` (JWE) — không trộn.
- Secret (receiver private JWK, relayer gas key) ở `runtime/secrets/` mode 0600; DB chỉ chứa public material. Log không chứa private key, shared secret, toàn bộ JWE hoặc plaintext payload.
- Raw signed tx được persist vào `transaction_attempts` **trước** broadcast; timeout → `pending_unknown`, reconcile theo txHash/gasNonce, không tạo order mới, không đổi gasNonce.
- Một relayer active: `pg_try_advisory_lock(42001)`.
- Khóa test: anvil #1 (owner), #2 (relayer gas) — khóa dev công khai.

## Review Focus

- Hai POST đồng thời cùng order nhưng JWE bytes khác (ephemeral key khác) → cùng orderHash, đúng một job → Task 5 (`API10`, `API14`).
- Order hợp lệ chữ ký nhưng owner chưa approve Router → relayer mô phỏng thất bại → `rejected` với lý do công khai, không broadcast → Task 6.
- Indexer chạy lại sau chain reset (genesis khác) → phát hiện mismatch, không giữ projection cũ → Task 8 (`OPS09`).
- Body JSON hợp lệ nhưng không phải chuỗi JWE (object, số) → `INVALID_REQUEST`, không crash → Task 4.
- Cursor lịch sử giả mạo/hỏng → `INVALID_REQUEST`, không lỗi 500 → Task 9.

---

### Task 1: DB, migrations, repository (C01)

**Files:** Create `deploy/compose/db.yml`, `db/migrations/0001_init.sql`, `services/backend/{package.json,tsconfig.json,vitest.config.ts}`, `services/backend/src/db/{pool.ts,migrate.ts,orders.ts,jobs.ts}`, `services/backend/test/helpers/db.ts`; Test `services/backend/test/db.test.ts`; Modify `Makefile` (`db-up`, `db-down`, `test-backend`)

**Interfaces:**
- `createPool(url?: string): pg.Pool` (mặc định `postgres://ecclab:ecclab@127.0.0.1:55432/ecclab`); `migrate(pool, schema: string): Promise<void>` (tạo schema nếu chưa có, chạy file `db/migrations/*.sql` theo thứ tự, bảng `schema_migrations`).
- `test/helpers/db.ts`: `freshDb(): Promise<{pool, schema, close()}>` (schema `t_<random>`, `search_path` đặt qua `options=-c search_path=...`).
- `orders.ts`: `insertOrder(db, o: NewOrder): Promise<{id: number, inserted: boolean, status: OrderStatus}>` (ON CONFLICT (chain_id, router, order_hash) DO NOTHING rồi đọc lại); `transition(db, id, from: OrderStatus[], to: OrderStatus, reason?: string): Promise<boolean>`; `getOrderByHash(db, chainId, router, hash)`; `listByOwner(db, owner, cursor?, limit)`.
- `jobs.ts`: `enqueue(db, orderId)` (partial unique index một job active/order); `claim(db, workerId, leaseMs): Promise<Job | null>` (`FOR UPDATE SKIP LOCKED`, lấy job `queued` hoặc lease hết hạn); `complete(db, jobId)`; `fail(db, jobId, reason)`.
- Bảng theo spec 01 §6: `orders, relay_jobs, transaction_attempts, chain_events, indexer_checkpoints, key_metadata` (+ `schema_migrations`). `orders.status` CHECK theo Global Constraints.

- [ ] **Step 1: Test.** `migrate_is_idempotent`; `insert_same_hash_twice_returns_existing`; `status_check_rejects_unknown`; `transition_only_from_allowed`; `one_active_job_per_order` (enqueue 2 lần → 1 job); `claim_skips_locked_and_respects_lease` (2 claim song song → job khác nhau/null; lease hết hạn → claim lại được); `chain_events_dedupe` (unique chain/blockHash/txHash/logIndex).
- [ ] **Step 2:** `make db-up` rồi chạy test → FAIL. **Step 3:** cài. **Step 4:** PASS. **Step 5:** Commit `feat(backend): postgres schema, migrations, repositories`.

### Task 2: Config, chain client, GET /config, GET /quote, readiness (C02)

**Files:** Create `services/backend/src/config.ts`, `src/chain.ts`, `src/api/{app.ts,errors.ts,routes/config.ts,routes/quote.ts,routes/health.ts}`, `test/helpers/chain.ts` (globalSetup: `bash scripts/chain/reset.sh`); Test `test/api.config.test.ts`

**Interfaces:**
- `loadConfig(env = process.env): AppConfig` — đọc `deployments/31337.json`, `RPC_URL` (mặc định `http://127.0.0.1:8545`), `DATABASE_URL`, `SECRETS_DIR` (mặc định `runtime/secrets`).
- `checkChain(cfg, client): Promise<{ready: boolean, problems: string[]}>` — chainId khớp, `genesisHash` khớp, có code tại router/pool.
- `buildApp(deps: {cfg, db, client, keys}): FastifyInstance`; `sendError(reply, status, code, message)`.
- Routes: `GET /config` → `{chainId, router, pool, tokenA, tokenB, schemaVersion: 1}`; `GET /quote?tokenIn=&amountIn=` → `{amountOut, fee: "3/1000", blockNumber}` (gọi `pool.quoteExactInput`); `GET /health/live` 200; `GET /health/ready` 200/503 kèm problems.

- [ ] **Step 1: Test.** `config_matches_manifest`; `quote_matches_pool` (so với `cast`-độc lập: tính bằng công thức ADR 0005 từ `getReserves`); `quote_bad_pair_400`, `quote_bad_amount_400` (âm, thập phân, > 2^256−1), `quote_amount_zero_400`; `API12_ready_fails_on_wrong_genesis` (cfg giả genesisHash khác → 503); `errors_have_request_id_no_stack`.
- [ ] Steps 2–5 như trên. Commit `feat(backend): config, chain checks, quote and health endpoints`.

### Task 3: Receiver key lifecycle, GET /receiver-key (C03)

**Files:** Create `src/keys/receiverKeys.ts`, `src/api/routes/receiverKey.ts`, `src/cli/keys.ts`; Test `test/keys.test.ts`

**Interfaces:**
- `generateReceiverKey(db, secretsDir, now): Promise<{kid}>` — P-256 qua `jose.generateKeyPair('ECDH-ES', {crv: 'P-256', extractable: true})`; private JWK ghi `secretsDir/receiver/<kid>.json` (0600); `key_metadata` (kid, purpose `receiver-ecdh`, public JWK, `valid_from`, `retire_after`, status `active`).
- `rotate(db, secretsDir, now, overlapMs): Promise<{newKid, retiringKid}>` — key cũ → `retiring` tới `now + overlapMs`.
- `resolveDecryptionKey(db, secretsDir, kid, now): Promise<CryptoKey | null>` — chỉ `active` hoặc `retiring` chưa hết hạn.
- `GET /receiver-key` → `{kid, jwk: {kty, crv, x, y}, validUntil}` của key `active`; 503 nếu không có.

- [ ] **Step 1: Test.** `API15_public_jwk_has_no_private_fields` (không có `d`, đúng kty EC, crv P-256, kid khớp); `secret_file_mode_0600`; `API05_unknown_kid_not_resolved`; `API06_rotation_window` (retiring giải được trong cửa sổ, hết cửa sổ → null); `no_active_key_503`.
- [ ] Steps 2–5. Commit `feat(backend): receiver key lifecycle`.

### Task 4: JWE receiver (C04)

**Files:** Create `src/envelope/{decrypt.ts,client.ts}`; Test `test/envelope.test.ts`

**Interfaces:**
- `encryptOrderPayload(payload: object, receiverJwk: JWK, kid: string): Promise<string>` (client; dùng bởi CLI, test, DApp M4).
- `decryptEnvelope(compact: unknown, resolveKey: (kid) => Promise<CryptoKey|null>): Promise<{ok: true, payload: unknown, kid} | {ok: false, reason: EnvelopeRejectReason}>` — kiểm theo thứ tự: là string ≤ 16 KiB → đúng 5 segment → protected header JSON, chỉ chứa khóa allowlist `alg, enc, kid, epk, typ`, `alg/enc/typ` đúng, không `zip`, `epk.kty = EC`, `epk.crv = P-256` → resolve kid → `jose.compactDecrypt` với `keyManagementAlgorithms: ['ECDH-ES'], contentEncryptionAlgorithms: ['A256GCM']` → JSON parse. `reason` chỉ dùng log nội bộ.

- [ ] **Step 1: Test.** `API01_roundtrip`; `API02_tamper_each_segment` (protected, iv, ciphertext, tag); `API03_wrong_alg_enc_curve` (A128GCM, ECDH-ES+A256KW, epk P-384); `API04_malformed` (4/6 segment, header không phải JSON, header có `zip`, header có khóa lạ, epk thiếu `y`, non-string input); `oversize_rejected_before_decode`; `unknown_kid`.
- [ ] Steps 2–5. Commit `feat(backend): JWE ECDH-ES/A256GCM receiver with strict header policy`.

### Task 5: Order validation, idempotency, POST /orders (C05)

**Files:** Create `src/orders/{validate.ts,service.ts}`, `src/api/routes/orders.ts`; Test `test/orders.test.ts`

**Interfaces:**
- `validatePayload(payload, cfg): {ok: true, order, signature, orderHash, owner} | {ok: false, code: 'INVALID_REQUEST'|'ORDER_REJECTED', reason}` — schema `order-payload` (packages/schemas), digest bằng viem `hashTypedData` với domain từ cfg, `recoverStrict` == owner, cặp token đúng cfg.
- `submitOrder(deps, compactJwe): Promise<{status: 202, orderHash, orderStatus} | {status: 4xx, code}>` — decrypt → validate → `insertOrder` (status `received`) → nếu mới: kiểm chain (deadline ≥ block.timestamp, `nonces(owner) == order.nonce`) → `validated` + `enqueue`, hoặc `rejected`.
- `POST /orders` body `{jwe: string}`.

- [ ] **Step 1: Test.** `API01_valid_order_202_validated`; `API09_bad_signature_ORDER_REJECTED_no_job`; `API07_bad_numbers` (số JSON, âm, float, 2^256, address sai); `API10_twenty_concurrent_same_order` (20 JWE khác bytes cùng order → 1 hàng orders, 1 job, mọi response cùng orderHash); `API14_resubmit_returns_existing_status`; `wrong_nonce_rejected`; `expired_rejected`; `wrong_pair_rejected`.
- [ ] Steps 2–5. Commit `feat(backend): order validation, idempotent submission`.

### Task 6: Relay worker (C06)

**Files:** Create `src/relayer/{worker.ts,gasKey.ts,rpc.ts}`; Test `test/relayer.test.ts`

**Interfaces:**
- `RelayRpc` interface (`simulate, signTransaction, sendRawTransaction, getTransactionReceipt, getTransactionCount`) với `viemRelayRpc(client, account)` và `faultyRpc(inner, faults)` cho test.
- `runOnce(deps: {db, rpc, cfg, workerId, leaseMs}): Promise<'idle'|'submitted'|'rejected'|'pending_unknown'>` — claim → mô phỏng `executeSwap` (lỗi → `rejected`, reason = tên custom error) → ký với `gasNonce = getTransactionCount(pending)` → INSERT `transaction_attempts` (tx_hash, gas_nonce, raw_tx, status `signed`) → broadcast → `submitted`; lỗi broadcast/timeout → `pending_unknown`.
- `acquireSingleton(db): Promise<boolean>` (`pg_try_advisory_lock(42001)`).

- [ ] **Step 1: Test.** `happy_path_submits_and_mines`; `simulation_revert_rejects_without_broadcast` (owner chưa approve); `OPS01_kill_before_claim` (job còn queued); `OPS02_kill_after_claim_before_persist` (lease hết hạn → worker khác claim, không mất order); `OPS03_kill_after_persist_before_broadcast` (restart dùng lại raw tx đã lưu, cùng gasNonce/txHash); `OPS10_second_relayer_cannot_acquire_lock`.
- [ ] Steps 2–5. Commit `feat(backend): relay worker with attempt journal`.

### Task 7: Timeout & reconcile (C07)

**Files:** Create `src/relayer/reconcile.ts`; Test `test/reconcile.test.ts`

**Interfaces:**
- `reconcile(deps): Promise<number>` — với mỗi order `submitted|pending_unknown`: receipt có → `confirmed`/`reverted`; không receipt + tx đã biết tới node → chờ; không receipt + node không biết tx + `getTransactionCount(latest) <= gasNonce` → rebroadcast cùng raw tx; RPC lỗi → giữ nguyên trạng thái, backoff.

- [ ] **Step 1: Test.** `OPS04_response_lost_after_broadcast` (faultyRpc broadcast xong rồi throw → `pending_unknown` → reconcile → `confirmed`, đúng 1 tx, không order mới); `OPS05_rpc_down_while_polling` (không đổi trạng thái vô căn cứ); `OPS06_receipt_failure_reverted` (tx revert on-chain do owner rút allowance giữa simulate và mine → `reverted`); `rebroadcast_same_raw_when_dropped`.
- [ ] Steps 2–5. Commit `feat(backend): reconcile pending transactions`.

### Task 8: Indexer & checkpoint (C08)

**Files:** Create `src/indexer/{scan.ts,projection.ts}`; Test `test/indexer.test.ts`

**Interfaces:**
- `indexOnce(deps: {db, client, cfg, batchSize}): Promise<{fromBlock, toBlock, events}>` — đọc checkpoint (mặc định `deployBlock`); kiểm block hash của checkpoint còn khớp chain, nếu không → `rollback` (xóa projection từ events orphan, đặt lại checkpoint về deployBlock, ghi problem); `getLogs(SwapExecuted)` theo batch; trong **một transaction**: insert `chain_events` (ON CONFLICT DO NOTHING), cập nhật order (`confirmed`, tx_hash, amount_out) theo orderHash, cập nhật checkpoint (block, hash).

- [ ] **Step 1: Test.** `indexes_swap_and_confirms_order`; `OPS07_restart_mid_batch_consistent` (lỗi giả giữa transaction → checkpoint không tiến, không duplicate); `OPS08_scan_twice_no_duplicates`; `OPS09_chain_reset_detected` (reset anvil → hash checkpoint không khớp → projection rollback); `event_for_unknown_order_recorded_not_crashing`.
- [ ] Steps 2–5. Commit `feat(backend): indexer with checkpoint and reorg/reset detection`.

### Task 9: History API (C09)

**Files:** Create `src/api/routes/history.ts`; Test `test/history.test.ts`

**Interfaces:** `GET /orders/:hash` → `{orderHash, status, owner, amountIn, amountOut?, txHash?, reason?, updatedAt}`; `GET /wallets/:address/orders?cursor=&limit=` → `{items, nextCursor}`; cursor = base64url(`<created_at_iso>|<id>`), keyset `(created_at, id) DESC`, `limit` 1..100 (mặc định 20).

- [ ] **Step 1: Test.** `get_order_by_hash`; `hash_malformed_400`, `not_found_404`; `API11_pagination_stable_under_inserts` (chèn thêm giữa các trang → không lặp/không mất hàng cũ); `bad_cursor_400`; `limit_out_of_range_400`; `address_bad_400`.
- [ ] Steps 2–5. Commit `feat(backend): order history API`.

### Task 10: Limits, logging, CLI, E2E (C10)

**Files:** Create `src/api/limits.ts`, `src/log.ts`, `src/cli/submit.ts`, `src/main/{api.ts,relayer.ts,indexer.ts}`; Test `test/limits.test.ts`, `test/e2e.test.ts`

**Interfaces:**
- Fastify `bodyLimit: 16384`; rate limit token-bucket theo IP (mặc định 30 req/10 s cho POST /orders) → 429 `RATE_LIMITED`.
- `log.ts`: pino với `redact` cho `jwe, payload, signature, privateKey, d, rawTx, authorization`.
- CLI `pnpm --filter @ecclab/backend cli submit --amount 1 --from LBA` (khóa owner = anvil #1): lấy config + receiver key qua API, approve nếu thiếu, ký EIP-712, mã hóa, POST, in orderHash; `cli status <hash>`.

- [ ] **Step 1: Test.** `API08_body_too_large_413`; `API08_rate_limited_429`; `API13_logs_have_no_secrets` (bắt log stream khi gửi order đúng và sai; không chứa JWE, signature, private JWK `d`, raw tx); `e2e_cli_to_history` (khởi động api + relayer + indexer trong process test, CLI submit → trong ≤ 15 s `GET /orders/:hash` = `confirmed` có txHash, số dư recipient tăng đúng `amountOut`).
- [ ] Steps 2–5. Commit `feat(backend): limits, redacted logging, CLI and end-to-end flow`.

---

**Xong M3 khi:** `make test` và `make test-backend` (cần `make db-up`, tự reset anvil) xanh; ghi trạng thái gate Q2-phần-backend vào `docs/experiments/Q2-backend.md`.
