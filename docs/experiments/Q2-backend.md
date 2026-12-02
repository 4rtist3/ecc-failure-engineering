# Gate Q2 (phần backend) — M3

Ngày: 2026-12-02. Nhánh `m3`. Chạy: `make db-up && make test-backend` (75 test, tự reset anvil) và `make test-backend-smoke` (api/relayer/indexer là 3 tiến trình riêng + CLI).

| Ca | Test | Trạng thái |
|---|---|---|
| API01 | `orders.test.ts::API01_valid_order_202_validated`, `unit/envelope.test.ts::API01_roundtrip` | PASS |
| API02–API04 | `unit/envelope.test.ts` (sửa từng segment; alg/enc/curve ngoài allowlist; segment sai, header lạ, `zip`, epk thiếu `y`, input không phải chuỗi) | PASS |
| API05–API06, API15 | `keys.test.ts` (kid lạ, cửa sổ xoay khóa, JWK công khai không có `d`, file khóa 0600) | PASS |
| API07 | `orders.test.ts::API07_bad_numbers_*` (số JSON, âm, float, 2^256, address sai) | PASS |
| API08 | `limits.test.ts` (body > 16 KiB → 413, vượt rate → 429) | PASS |
| API09 | `orders.test.ts::API09_bad_signature_ORDER_REJECTED_no_job` | PASS |
| API10, API14 | 20 JWE khác bytes cùng order → 1 order, 1 job; gửi lại trả trạng thái hiện có | PASS |
| API11 | `history.test.ts` (keyset ổn định khi chèn thêm, cùng mili giây) | PASS |
| API12 | `api.config.test.ts::API12_ready_fails_on_wrong_genesis` | PASS |
| API13 | `limits.test.ts::API13_logs_have_no_secrets` + quét log smoke | PASS |
| OPS01–OPS03, OPS10 | `relayer.test.ts` (kill trước claim / sau claim / sau persist; advisory lock) | PASS |
| OPS04–OPS06 | `reconcile.test.ts` (mất response sau broadcast, RPC sập khi poll, receipt revert) + rebroadcast khi tx bị rơi | PASS |
| OPS07–OPS09 | `indexer.test.ts` (lỗi giữa batch, quét lại, reset chain) | PASS |
| E2E | `e2e.test.ts` + `make test-backend-smoke` | PASS |

Chưa thuộc M3: OPS11–OPS15 (giới hạn evidence, restore, readiness/liveness trong Compose) → V03/V04; UI01–UI12 → M4.

**Q2 (phần backend): PASS.** Q2 đầy đủ cần DApp (M4).
