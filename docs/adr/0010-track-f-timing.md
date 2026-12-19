# ADR 0010 — Đo timing và phạm vi Track F

**Status:** Accepted (2026-12-03)

**Context:** Host yêu cầu là Linux x86_64 (pin core, tắt turbo). Máy hiện tại là Apple M1 arm64, timer `mach_absolute_time` độ phân giải ~41.67 ns, không pin core — không đạt chuẩn đo CVE thực.

**Decision:**
- **Timer:** `mach_absolute_time`, quy đổi ns qua timebase (125/3). `environment.json` ghi `host_suitable_for_cve_timing=false` + lý do. Host khác = experiment khác.
- **Phương án dự phòng:** chạy **đầy đủ phương pháp trên control synthetic** (probe native vuln/constant-time); tín hiệu positive ~µs >> resolution mới coi đo được; **không** gọi tín hiệu synthetic là tái hiện CVE.
- **Thống kê:** quyết định detection bằng **effect size + CI** (CI chênh median loại 0 và chênh > resolution), p-value phụ; null case giữ sensitivity limit; không suy "hết leakage" từ p>0.05.
- **Translator gate (threaded):** chữ ký có nonce-MSB = bit class, timing rò bit đó; ngưỡng phân lớp được fit **không nhãn** (2-cluster trên nửa đầu trace), hướng cố định theo giả thuyết leak (chậm hơn ⇒ bit 1), rồi xác minh dự đoán khớp truth MSB trên holdout (≥0.9) mới coi là nonce_msb; recovery dùng **chính MSB dự đoán từ timing** để chọn tập biased đưa vào HNP (M6) — timing được thread vào khôi phục, không phải tập chữ ký mới rời rạc. Leak không xác minh/inverse → dừng ở detection, không chạy solver.
- **Kết luận hai mức:** leakage detection và key recovery tách biệt; synthetic và real tách rõ.
- **Real-CVE measurement:** **chưa hoàn thành** (giới hạn host) — để dành host Linux x86_64 / corpus historical M8.

**Consequences:** Kết quả Track F ở M7 là chứng minh phương pháp + nối HNP trên synthetic, không phải số liệu CVE thực. Thống kê thuần Python (bootstrap, Mann–Whitney) — không numpy/scipy. Độ phân giải 41.67 ns giới hạn tín hiệu đo được tối thiểu.

## Bổ sung 2026-12-07 — timer theo nền tảng, compiler không hardcode

Quyết định trên chỉ chạy được trên macOS (`mach_absolute_time` trong cả Python và C, `clang` hardcode), trong khi
host yêu cầu là Linux x86_64. Giữ nguyên ý chính, sửa phần triển khai:

- **Timer:** probe C dùng `clock_gettime(CLOCK_MONOTONIC)` trên Linux, `mach_absolute_time` trên macOS; Python
  (`lab.track_f.environment.timer_info`) chọn theo `platform.system()`.
- **Độ phân giải:** do **chính probe C tự đo** (`probe timer`, trung vị các bước tăng nhỏ nhất) và được dùng để
  phân tích chính các vết do probe đó đo. Giá trị đo từ Python chỉ là **ước lượng trên** (gồm overhead của
  interpreter) và được ghi nhãn `estimate` — đã thấy sai tới 17.080 ns so với 40 ns đo bằng C trên cùng máy.
- **Compiler:** `$CC`, ngược lại `clang` → `gcc` → `cc` đầu tiên có trên `PATH`; lệnh được ghi vào
  `collection.json` để chứng minh hai phía dùng cùng toolchain. Không có compiler thì báo lỗi rõ ràng.
- **Không đổi:** thống kê, translator gate, hai mức kết luận; kết luận vẫn là **chưa đo CVE thực ở mức đủ chuẩn x86_64**
  (D6 chỉ có record detection-level aarch64, kết quả null — xem bổ sung cuối).

**Bằng chứng:** `lab.cycle --track F` trên Linux/aarch64 (16/12/2026, scale 1000, n = 200/class): `vuln`
detected (median 2000 ns vs 3960 ns, chênh 1960 ns, CI `[1960, 1960]`, p≈2,6e-77), `fixed`
not_detected (chênh 0, p≈0,46, giới hạn cảm biến 40 ns) → `fixed_verified`. Cùng ngày, cặp OpenSSL
thật 3.0.15/3.0.16 được đo riêng ở mức detection-level trên aarch64 (`cntvct_el0`, 40 ns/tick,
3000 chữ ký/bản): median 5 157 560 ns vs 5 152 320 ns, `detectable=false`, host không đủ chuẩn ~300 ns —
record `data/public-corpus/D6/openssl-cve-2024-13176-timing.json`; dossier D7 ghi `blocked`.
ADR này **không** tuyên bố đã đạt yêu cầu 100.000 vết / RDTSC / host x86_64.
