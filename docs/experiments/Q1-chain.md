# Gate Q1 — Chain (M2)

Ngày: 2026-12-02. Commit: nhánh `m2`.

| Ca | Test | Trạng thái |
|---|---|---|
| SC01 | `Router.t.sol::test_SC01_happy_path` | PASS |
| SC02 | `RouterSecurity.t.sol::test_SC02_replay_same_order`, `test_replay_with_mutated_signature_bytes` | PASS |
| SC03 | `test_SC03_two_orders_same_nonce` | PASS |
| SC04 | `test_SC04_field_tamper` (8 trường) | PASS |
| SC05–SC07 | `test_SC05_wrong_chainid`, `test_SC06_wrong_verifying_contract`, `test_SC07_wrong_name_or_version` | PASS |
| SC08 | `test_SC08_deadline_boundaries` (deadline−1, =, +1) | PASS |
| SC09 | `test_SC09_zero_recipient_zero_amount_bad_pair` | PASS |
| SC10 | `test_SC10_insufficient_allowance_or_balance` (nonce không bị tiêu) | PASS |
| SC11 | `test_SC11_min_out_too_high` | PASS |
| SC12 | `test_SC12_high_s_bad_length_bad_v` | PASS |
| SC13 | `Pool.t.sol::test_SC13_swap_only_router` | PASS |
| SC14 | `test_SC14_stale_quote_protected_by_min_out` | PASS |
| SC15–SC16 | `PoolQuoteVectors.t.sol` (14 vector Python độc lập, lệch decimals 18/6, 1 wei, 2^111, gần uint112) | PASS |
| SC17–SC19 | `Pool.t.sol` add lần đầu/lần sau, remove một phần/toàn bộ, remove quá số dư / min quá cao | PASS |
| SC20 | `Reentrancy.t.sol` (3 đường re-entry) | PASS |
| SC21 | `PoolInvariant.t.sol` (256 runs × 500 calls: k không giảm qua swap, reserve ≤ balance, LP supply khớp) | PASS |
| SC22 | `LabToken.t.sol::test_SC22_non_minter_cannot_mint` | PASS |
| Tích hợp | `make test-chain`: reset anvil → deploy (Router tại `0x5FbDB2315678afecb367f032d93F642f64180aa3`) → seed → ký EIP-712 bằng `cast` → relayer gửi `executeSwap` → `SwapExecuted`, nonce = 1 → replay bị revert; chạy 2 lần liên tiếp | PASS |

Coverage dòng: Pool 100%, Router 94,6%, LabToken 100%, Faucet 100%, PoolMath 100%.

**Q1: PASS.** Ngoài phạm vi (ghi rõ): token fee-on-transfer/rebasing, hủy order, nhiều pool, finality/reorg (xử lý ở indexer M3).
