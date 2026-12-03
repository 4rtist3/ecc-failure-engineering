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
