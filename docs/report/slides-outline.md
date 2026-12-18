# Outline slide (tác giả dựng slide thật)

~16–18 slide. Mỗi mục là một slide; nội dung số liệu lấy từ `docs/report/report.md`.

## 1. Tiêu đề & bối cảnh
Đề tài 14: ECC Cryptanalysis & Implementation Failure Engineering. Đồ án môn mật mã học, cục bộ.

## 2. Mục tiêu & phạm vi
Sàn swap EVM cục bộ + lab ECC 4 track + baseline + 7 CVE (6 Proposal + CVE-2019-9155 Revised) + corpus + báo cáo tái lập.

## 3. Cơ sở: ECC, ECDLP, ECDH, ECDSA, HNP
Nhắc nhanh nền tảng để hiểu các lớp thất bại.

## 4. Kiến trúc hệ thống
DApp → JWE → backend → relayer → Router/Pool → indexer; runner → manifest → evaluator → report.

## 5. Track D — invalid-curve / small-subgroup
Oracle, CRT, Q-count vs success.

## 6. Track E — HNP (biased nonce)
Lattice, secp256k1/P-521, số chữ ký tối thiểu.

## 7. Track F — timing side-channel
Probe native, controls, effect size/CI, giới hạn host.

## 8. Track G — verifier policy
Ma trận accept/reject, replay, before/after.

## 9. Baseline A/B/C
ECDLP toy, weak curve Pohlig–Hellman, nonce reuse.

## 10. Bảy CVE historical — trạng thái thực
2 reproduced / 3 partially_reproduced / 1 literature_only (OpenPGP.js) / 1 blocked (OpenSSL, đã đo detection-level null trong D6); bảng provenance.

## 11. So sánh vulnerable/fixed
node-forge, go-jose, Bouncy Castle: trước/sau vá.

## 12. Trung thực học thuật
Không overclaim: class-level vs real build; phần không đo/không build ghi rõ.

## 13. Corpus & tái lập
Registry D1–D8, nhãn, SHA-256; backup/restore; clean-rebuild; compose profiles; CI.

## 14. Thống kê & đánh giá
CI 95%, p-value, đo trước/sau cùng ngân sách; evaluator độc lập.

## 15. Demo trực tiếp
Theo `demo-script.md`: test xanh, run_h --live, dashboard.

## 16. Kết luận & hướng mở rộng
Giới hạn host (timing thực, P-521 recovery), công việc tiếp theo.
