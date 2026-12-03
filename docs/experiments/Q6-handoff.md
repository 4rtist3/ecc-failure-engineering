# Gate Q6 — Bàn giao (M9)

Ngày: 2026-12-03. Nhánh `m9`. Chạy: `make test-m9` (25 test) + `make test` (toàn bộ). Đồ án môn
mật mã học, cục bộ. **Trung thực:** code bàn giao đã hoàn thành; văn xuôi 40–60 trang, slide thực
và video demo là **khung + dữ liệu thật**, tác giả hoàn thiện.

## Nghiệm thu V01–V06 + L06

| Gói | Tiêu chí | Bằng chứng | Trạng thái |
|---|---|---|---|
| L06 | Report/metrics sinh từ raw + config, không số tay | `lab/reporting/portfolio.py` + test no-secret | code-complete |
| V01 | Dashboard chỉ đọc run/evidence | `lab/reporting/dashboard.py` (HTML tĩnh) | code-complete |
| V02 | Hiện cả run failed/timed_out; chặn path traversal (UI10/UI11) | `safe_path.resolve_artifact` (từ chối `..`/tuyệt đối/symlink); dashboard liệt kê mọi status | code-complete |
| V03 | Compose profiles standard/vulnerable/fixed; CI | `deploy/compose/profiles.yml`; `.github/workflows/ci.yml` chạy `make test` | code-complete |
| V04 | Backup/restore, fault drill, clean rebuild | `lab/ops/backup.py` (round-trip SHA-256, restore an toàn traversal); `scripts/ops/*.sh` | code-complete |
| V05 | Đo trước/sau vá; raw logs; báo cáo 40–60 trang | `before_after.py` (từ dossier); `thesis.py` khung + bảng thật | code-complete (khung); **văn xuôi: tác giả** |
| V06 | Slide, video demo | `slides-outline.md`, `demo-script.md` (lệnh thật) | khung; **slide/video: tác giả** |

## Bảo mật & trung thực đã kiểm
- **Path traversal:** resolver từ chối `..`, đường tuyệt đối, symlink thoát gốc (test đủ 3 ca).
- **Không lộ secret:** aggregator/thesis chỉ surface field whitelist; test no-secret.
- **Hiện mọi run:** dashboard/portfolio liệt kê cả failed/timed_out (test).
- **Không bịa số:** bảng báo cáo sinh từ artifact thật; CVE counts khớp `summary.json`.
- **Backup round-trip:** SHA-256 toàn cây sau restore khớp trước backup (gồm file rỗng); restore bỏ entry traversal.

## Phần tác giả hoàn thiện (không phải lỗ hổng kỹ thuật, là deliverable người viết)
- Văn xuôi diễn giải 40–60 trang (khung + toàn bộ bảng số thật đã có trong `docs/report/report.md`).
- Slide trình bày (outline đã có) và video demo (kịch bản lệnh thật đã có).

## Trạng thái Q6
**CONDITIONAL → code bàn giao đạt**; còn lại là phần soạn thảo/thuyết trình của tác giả (văn xuôi,
slide, video) — đã có khung + dữ liệu thật để hoàn thiện.
