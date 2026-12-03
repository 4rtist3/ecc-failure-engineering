# Gate Q4 (Track E) — M6

Ngày: 2026-12-02. Nhánh `m6`. Chạy: `make test-m6` (24 test nhanh) + `make test-slow` (HNP secp256k1 + E07). Gate Q4 tổng vẫn **CONDITIONAL** (D, E, G đạt; Track F ở M7).

## Nghiệm thu Track E (03 §7 Track E)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Generator tạo chữ ký verify được; evaluator kiểm constraints đúng model | `test_track_e_generator.py`, `test_hnp_core.py` (verify), `evaluate_hnp` | PASS |
| 2 | Ghi hash interpretation, curve, bias/bound, lattice dim/scaling/embedding, phiên bản LLL/BKZ | `track-e.md` §E01/E05; solver metrics `lattice_dim`; fpylll 0.6.4 | PASS |
| 3 | Baseline dễ, control secure, đối chiếu reference | sweep cấu hình dễ; secure control (bias giả định, nonce entropy); evaluator holdout | PASS |
| 4 | Grid sample/bias/budget và tuning chốt trước sweep | `run_e.GRID` cố định; tách tuning/holdout | PASS |
| 5 | Success rate nhiều trial kèm CI; giữ timeout/không recovery | `run_e.sweep` + Wilson CI; cấu hình thất bại giữ lại | PASS |
| 6 | Re-test signer fixed; không cam kết cứu khóa đã lộ | `run_fixed.retest` (`old_key_still_exposed=True`) | PASS |
| 7 | Demo swap chỉ dùng secp256k1 recovered; P-521 chỉ adapter | E07 crypto-level (recover_strict về owner); on-chain để M4 | PARTIAL — secp256k1 đạt; adapter P-521 (PuTTY CVE) để M8; on-chain để M4 |

## Baseline C (L07 phần C)

Khôi phục `d` dạng đóng từ hai chữ ký dùng chung nonce; nonce khác → không áp dụng. `test_baseline_c.py` PASS.

## Còn thiếu cho Q4 đầy đủ
- Track F (timing) — M7, cần host Linux x86_64.
- E07 thực thi on-chain + balances — M4 (phụ thuộc U07/DApp).
- Adapter P-521 (PuTTY CVE biased-nonce) — M8 (historical), mới minh họa secp256k1 ở M6.

## Track E+ (bổ sung, 2026-12-03)
Mở rộng lattice kiểu CTF: recentering (khôi phục P-521 9-bit thật), model msb_known/lsb_known/window
(một solver tổng quát), linear nonce relation (đại số). Sweep E05 thêm msb_known/lsb_known trên
secp256k1 (100%, CI 95%). Corpus D8 ctf-style. Xem `docs/experiments/track-e-plus.md`,
[ADR 0012](../adr/0012-track-e-plus-lattice.md). PuTTY P-521 nay khôi phục khóa thật nhưng vẫn
`partially_reproduced` (chữ ký synthetic, không phải binary).
