# Gate Q5 — CVE historical (M8)

Ngày: 2026-12-03. Nhánh `m8`. Chạy: `make test-m8` (logic+dossier) và
`uv run python -m lab.cve.run_h --live` (bằng chứng thật). Đồ án môn mật mã học, cục bộ.

## Nghiệm thu (proposal §3 — sáu CVE có provenance và trạng thái thực)

| # | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| 1 | Sáu CVE có provenance xác minh từ advisory gốc | `lab/cve/catalog.py` (NVD/CERT, go-jose 1.0.4 đính chính) | PASS |
| 2 | Trạng thái thực ∈ {reproduced, partially, literature_only, blocked}, suy ra chứ không khẳng định | `lab/cve/dossier.py` status guard + test | PASS |
| 3 | Không overclaim: class_synthetic ≤ partially; build thật partial ≤ partially | guard + `test_no_fake_reproduced` | PASS |
| 4 | Build thật ở đâu khả thi, log/bằng chứng giữ lại | node-forge/go-jose/Bouncy Castle real_build; `D7/*.json` | PASS |
| 5 | Phần không đo/không build ghi rõ lý do | OpenSSL literature_only (host), PuTTY/pyca class-level | PASS (đánh nhãn trung thực) |
| 6 | Before/after bản vá | node-forge 1.3.3/1.4.0; go-jose 1.0.3/1.0.4; BC 1.50/1.51 | PASS |

## Phân bố trạng thái (từ run --live)
| trạng thái | số CVE | CVE |
|---|---|---|
| reproduced | 2 | node-forge, Bouncy Castle |
| partially_reproduced | 3 | go-jose, PuTTY P-521, pyca |
| literature_only | 1 | OpenSSL timing |
| blocked | 0 | — |


## Còn mở
- Đo timing OpenSSL thật cần host Linux x86_64 (ADR 0010) — ngoài phạm vi host hiện tại.
- Witness off-subgroup SECT thật cho pyca cần build OpenSSL có SECT + số học GF(2^m) — để ngỏ;
  lớp lỗi đã minh hoạ ở mức class.

## Q5 tổng
**CONDITIONAL → đạt mức phương pháp + bằng chứng thật nơi khả thi**; phần đo timing thực để host Linux.
