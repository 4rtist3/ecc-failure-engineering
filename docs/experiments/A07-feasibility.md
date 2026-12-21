# A07 — Spike khả thi E / F / H

Ngày: 2026-12-02. Máy: Apple M1 (arm64, 4P+4E), macOS, Python 3.12.16.

## 1. HNP (Track E)

| Mục | Đã thử | Kết quả | Quyết định |
|---|---|---|---|
| fpylll trên arm64 | `uv add fpylll` (0.6.4, kèm cysignals) | Cài wheel được, LLL/BKZ chạy | Dùng fpylll trực tiếp; SageMath chỉ để đối chiếu |
| Smoke secp256k1, 8 bit MSB = 0, 60 chữ ký | `lab/tests/test_hnp_smoke.py` (marker slow) | Khôi phục đúng d, ~0,2 s | Pipeline lattice dùng được |
| Kiểm soát âm: 20 chữ ký × 8 bit (160 < 256 bit thông tin) | cùng test | Trả None như mong đợi | Giữ làm control |
| Số chữ ký tối thiểu (≥ 3/5 seed, LLL rồi BKZ-20) | quét m = 28..88 bước 4 | bias 8 bit: m = 40 (5/5, 0,20 s); bias 6 bit: m = 56 (4/5, 0,54 s); bias 4 bit: chưa đạt tới 88 | Bias thấp cần recentering/BKZ lớn hơn hoặc hướng BDD/predicate (M6); số liệu này là pilot, chưa phải kết quả E05 |

Lưu ý: PuTTY CVE-2024-31497 là P-521 với 9 bit thiên lệch; smoke ở trên là secp256k1, chỉ chứng minh môi trường.

## 2. Timing (Track F)

| Mục | Đã thử | Kết quả | Quyết định |
|---|---|---|---|
| Bộ đếm ARM `cntvct_el0` | đọc liền 1e6 lần (C, -O2, `isb`) | `cntfrq_el0` = 24 MHz → 41,67 ns/tick; delta nhỏ nhất khác 0 = 3 tick; trung bình bị một outlier lớn làm lệch (cần lọc) | Độ phân giải ~42 ns thô hơn nhiều so với cycle counter x86 |
| `clock_getres(CLOCK_MONOTONIC_RAW)` | | 42 ns | Như trên |
| Pin core / tắt turbo trên macOS | — | macOS không hỗ trợ pin core chuẩn; P/E core lẫn nhau | Không đạt yêu cầu "host Linux phù hợp" của proposal §5.1 |

**Quyết định:** Track F đo trên host **Linux x86_64** (RDTSC + `lfence`, pin core, tắt turbo/SMT nếu được). Chưa có máy → mở mục chặn F01. Dự phòng: đo trên M1 với timer 41,67 ns và ghi rõ giới hạn trong report; không coi kết quả đó là tương đương phép đo x86.

## 3. Build historical (Track H)

Phiên bản lỗi/vá **chưa xác minh từ advisory gốc trong spike này** (tra cứu web chưa hoàn tất). Cột phiên bản dưới đây chỉ ghi theo proposal, phải kiểm lại từ advisory/NVD ở H01 trước khi build.

| CVE | Thành phần | Theo proposal | Trạng thái | Ghi chú |
|---|---|---|---|---|
| CVE-2015-7940 | Bouncy Castle (Java) | thiếu point validation ECDH | not_tried | Cần JDK cũ trong container |
| CVE-2016-9121 | go-jose (JWE ECDH-ES) | bỏ curve check | not_tried | Máy chưa có Go → container |
| CVE-2024-31497 | PuTTY P-521 | 0.68–0.80 lỗi, 0.81 vá | not_tried | Build từ source trong container Linux |
| CVE-2024-13176 | OpenSSL ECDSA inversion | build trước/sau bản vá | detection-level null (D6); dossier `blocked` | Spike ban đầu not_tried; sau đó đo detection-level trên aarch64 (null), cần đúng host Linux x86_64 cho ~300 ns |
| CVE-2026-26007 | pyca/cryptography SECT | thiếu subgroup check | reproduced (đợt 15) | Bánh xe `cryptography` đã đóng gói OpenSSL có SECT + `GF(2^m)`, nên không cần build OpenSSL riêng; witness là điểm bậc 2 `(0,1)` trên ba đường cong Koblitz (`b = 1`) |
| CVE-2026-33895 | node-forge Ed25519 | chấp nhận S ≥ L | not_tried | Chọn bản qua npm sau khi xác minh advisory |

## 4. Gate Q0

Requirements map (30 REQ), threat model, ADR 0001–0006, schema chung (4 schema, fixtures TS/Python), golden vector EIP-712 (5 case, khớp TS/Python/Solidity) đã có và nhất quán.

**Q0: CONDITIONAL** — thiếu: (1) phiên bản CVE chưa xác minh từ advisory gốc (H01); (2) chưa có host Linux x86_64 cho Track F; (3) cách ly truth mới ở mức layout + env (EV03 một phần, xem truth-isolation.md).
