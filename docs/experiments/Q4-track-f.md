# Gate Q4 (Track F) — M7

Ngày: 2026-12-03. Nhánh `m7`. Chạy: `make test-m7`. **Phần đo CVE thực chưa hoàn thành** vì host Apple M1 không đạt chuẩn (Linux x86_64); phương pháp + controls + hai mức đạt trên synthetic.

## Nghiệm thu Track F (03 §7 Track F)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Metadata host/build/timer/unit + calibration | `environment.py`, `timer_info` (41.67 ns), `host_suitable_for_cve_timing=false` | PASS |
| 2 | Positive/negative controls có nhãn; delay giả không tính target thực | `controls.py` (positive sep 4416ns, negative 0); nhãn synthetic | PASS |
| 3 | Trace thật trước/sau, cùng điều kiện, xử lý noise | `collect_run.py` interleaved + raw + exclusions; min-estimate | PASS (synthetic) |
| 4 | Effect size, CI, phân phối, holdout classification | `analysis.py` (effect 2.0, CI loại 0, Mann–Whitney, FP/FN=0) | PASS |
| 5 | Translator chỉ tạo constraint khi kiểm chứng; inverse≠MSB | `translator.py` (validate holdout ≥0.9 rồi mới nối HNP) | PASS |
| 6 | Hai mức: detection vs recovery; chưa recovery vẫn báo detection | `run_fixed.retest` (hai trường tách biệt) | PASS |
| 7 | Nếu không có trace thật → ghi chưa hoàn thành đo thực | `track-f.md`/ADR 0010 ghi rõ real-CVE chưa hoàn thành (host) | PASS (đánh nhãn trung thực) |

## Còn thiếu cho Q4 đầy đủ
- **Đo CVE thực** (OpenSSL P-521 / build cụ thể) trên host Linux x86_64 — chưa hoàn thành ở M7; corpus/CVE historical ở M8.

## Trạng thái Q4 tổng
Tracks **D, E, F, G** đã có report + controls + raw + re-test + giới hạn (ở mức phương pháp; F phần đo thực đánh nhãn chưa hoàn thành). Q4 = **CONDITIONAL** → chỉ còn phần đo timing thực của F (host Linux) để đạt đầy đủ.
