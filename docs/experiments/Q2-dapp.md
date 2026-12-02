# Gate Q2 (phần DApp) — M4

Ngày: 2026-12-02. Nhánh `m4`. Chạy: `make test-m4` (39 test unit+component vitest/jsdom + typecheck) và `make test-dapp-e2e` (U07 trên anvil+backend). Q2 PASS khi cả backend (M3) và DApp (M4) đạt.

| Ca | Test | Trạng thái |
|---|---|---|
| UI01 | `ConnectPanel.test.tsx` (chưa connect / sai chain → guide, chặn ký; đúng chain → hiện address+balance) | PASS |
| UI02 | `session.test.ts` (đổi account/chain hủy ký pending; cùng account giữ) | PASS |
| UI03 | `ReviewPanel.test.tsx` (user reject → rejected, không "submitted") | PASS |
| UI04 | `ReviewPanel.test.tsx` (allowance đủ → không re-approve, chỉ retry order) | PASS |
| UI05 | `HistoryPanel.test.tsx` + `SubmitPanel.test.tsx` (202/received/submitted không phải success; chỉ confirmed) | PASS |
| UI06 | `HistoryPanel.test.tsx` (refresh truy lại bằng hash, không tạo order mới); `lifecycle.test.ts` (pending_unknown không resubmit) | PASS |
| UI07 | `quote.test.ts` + `SwapForm.test.tsx` (response cũ out-of-order không ghi đè) | PASS |
| UI08 | `amount.test.ts` + `SwapForm.test.tsx` (decimal→base unit integer; chặn float/scientific/zero) | PASS |
| UI09 | `App.test.tsx` (shell + gate kết nối; luồng standard) | PASS |
| UI12 | `LiquidityPanel.test.tsx` (quote add theo tỉ lệ pool, fee/rounding, approve/receipt/error) | PASS |
| U04 | `envelope.test.ts` (JWE browser ECDH-ES/A256GCM typ ecclab-order+jwe), `order.test.ts` (digest khớp golden vector), `submit.test.ts` | PASS |
| U07 | `tests/e2e/dapp-swap.ts` — approve→sign→encrypt→relay→**confirmed**, balance recipient tăng đúng amountOut, idempotent, account-change hủy ký; từ clean deployment | PASS |

Lưu ý: UI10 (lab dashboard failed runs) và UI11 (artifact path traversal) thuộc lab dashboard read-only → M9, ngoài phạm vi M4. Component test dùng @testing-library/react + jsdom; logic test chạy môi trường node.
