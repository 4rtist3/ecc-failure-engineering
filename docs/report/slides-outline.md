# Outline slide (tác giả dựng slide thật)

~17–19 slide. Mỗi mục là một slide; nội dung số liệu lấy từ `docs/report/report.md`.

## 1. Tiêu đề & bối cảnh
Đề tài 14: ECC Cryptanalysis & Implementation Failure Engineering. Đồ án môn mật mã học, cục bộ.

## 2. Mục tiêu & phạm vi
Sàn swap EVM cục bộ + lab ECC 4 track + baseline + 7 CVE (6 Proposal + CVE-2019-9155 Revised) + corpus + báo cáo tái lập.

## 3. Cơ sở: ECC, ECDLP, ECDH, ECDSA, HNP
Nhắc nhanh nền tảng để hiểu các lớp thất bại.

## 4. Kiến trúc hệ thống
DApp → JWE → backend → relayer → Router/Pool → indexer; runner → manifest → evaluator → report.

## 5. Mô hình tổng quát đồ án
Hình `docs/report/figures/model-overview.png` (chín bước × bốn track, hộp `W_eff`, corpus → run → cycle → dossier);
giải thích hình ở `docs/report/model-overview.md`, mục 1.5 của báo cáo. Một slide để nói "đồ án này là một vòng lặp
đo, không phải một danh sách thí nghiệm".

## 6. Track D — invalid-curve / small-subgroup
Oracle, CRT, Q-count vs success.

## 7. Track E — HNP (biased nonce)
Lattice, secp256k1/P-521, số chữ ký tối thiểu; ablation (mục 4.2.6: thành phần nào của chuỗi tấn công quyết định
kết quả) và bộ hồi quy `ctf-benchmarks/` theo sáu cấu hình của mục 8.2 bản đề xuất (mục 4.2.7).

## 8. Track F — timing side-channel
Probe native, controls, effect size/CI, giới hạn host.

## 9. Track G — verifier policy
Ma trận accept/reject, replay, before/after.

## 10. Baseline A/B/C
ECDLP toy, weak curve Pohlig–Hellman, nonce reuse.

## 11. Bảy CVE historical — trạng thái thực
3 reproduced / 3 partially_reproduced (go-jose, PuTTY P-521, OpenPGP.js: bản dựng thật + oracle residue) / 0 literature_only / 1 blocked (OpenSSL, đã đo detection-level null trong D6); bảng provenance.

## 12. So sánh vulnerable/fixed
node-forge, go-jose, Bouncy Castle: trước/sau vá.

## 13. Trung thực học thuật
Không overclaim: class-level vs real build; phần không đo/không build ghi rõ.

## 14. Corpus & tái lập
Registry D1–D8, nhãn, SHA-256; backup/restore; clean-rebuild; compose profiles; CI.

## 15. Thống kê & đánh giá
CI 95%, p-value, đo trước/sau cùng ngân sách; evaluator độc lập; ablation giữ cố định dữ liệu và gỡ từng thành phần.

## 16. Demo trực tiếp
Theo `demo-script.md`: test xanh, run_h --live, dashboard.

## 17. Kết luận & hướng mở rộng
Giới hạn host (timing thực, P-521 recovery), công việc tiếp theo.
