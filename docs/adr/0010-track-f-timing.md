# ADR 0010 — Đo timing và phạm vi Track F

**Status:** Accepted (2026-12-03)

**Context:** Host yêu cầu là Linux x86_64 (pin core, tắt turbo). Máy hiện tại là Apple M1 arm64, timer `mach_absolute_time` độ phân giải ~41.67 ns, không pin core — không đạt chuẩn đo CVE thực.

**Decision:**
- **Timer:** `mach_absolute_time`, quy đổi ns qua timebase (125/3). `environment.json` ghi `host_suitable_for_cve_timing=false` + lý do. Host khác = experiment khác.
- **Phương án dự phòng:** chạy **đầy đủ phương pháp trên control synthetic** (probe native vuln/constant-time); tín hiệu positive ~µs >> resolution mới coi đo được; **không** gọi tín hiệu synthetic là tái hiện CVE.
- **Thống kê:** quyết định detection bằng **effect size + CI** (CI chênh median loại 0 và chênh > resolution), p-value phụ; null case giữ sensitivity limit; không suy "hết leakage" từ p>0.05.
- **Translator gate (threaded):** chữ ký có nonce-MSB = bit class, timing rò bit đó; xác minh dự đoán khớp truth MSB trên holdout (≥0.9) rồi mới coi là nonce_msb; recovery dùng **chính MSB dự đoán từ timing** để chọn tập biased đưa vào HNP (M6) — timing được thread vào khôi phục, không phải tập chữ ký mới rời rạc. Leak không xác minh/inverse → dừng ở detection, không chạy solver.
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
- **Không đổi:** thống kê, translator gate, hai mức kết luận, kết luận "chưa đo CVE thực".

**Bằng chứng:** `lab.cycle --track F` trên Linux/aarch64: `vuln` detected (chênh median 1.840 ns), `fixed`
not_detected (chênh 0) → `fixed_verified`. ADR này **không** tuyên bố đã đạt yêu cầu 100.000 vết / RDTSC / host x86_64.
