# docs/report — bàn giao (handoff)

Các deliverable M9. **Quan trọng — trung thực:** phần code sinh `report.md` là **khung + bảng số
thật** từ artifact (`runs/`, `data/public-corpus/`). **Văn xuôi 40–60 trang, slide thực và video
demo là của tác giả hoàn thiện** — marker `[Phần văn xuôi: tác giả hoàn thiện]` đánh dấu nơi viết.

## Sinh lại (từ artifact thật)
- Báo cáo portfolio: `uv run python -m lab.reporting.portfolio` → `docs/report/portfolio.md`
- Khung luận văn: `uv run python -m lab.reporting.thesis` → `docs/report/report.md`
- So sánh vulnerable/fixed: `uv run python -m lab.reporting.before_after`
- Dashboard chỉ đọc: `uv run python -m lab.reporting.dashboard` → `runtime/dashboard/index.html`
- Sơ đồ Lựa chọn 2 (kiến trúc + luồng lệnh swap): `python -m lab.reporting.architecture` → `docs/report/figures/*.png|svg`.
- Bản gộp để nộp (Word + PDF, ảnh nhúng, bảng rộng ở trang ngang): nguồn là `security-architecture.md`;
  cài tool xuất `uv pip install --python <venv>/bin/python python-docx reportlab` rồi
  `python scripts/docs/export_security_doc.py` → file `.docx`/`.pdf` cùng tên trong `docs/report/` (sinh khi cần, không commit).

## Vòng lặp đề bài (mục tiêu gốc)
- Xem lỗi đang bật ở đâu: `cat deploy/profiles/D_missing_validation.yaml` (một file parameter cho mỗi profile; sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy).
- Chạy cả vòng: `make cycle TRACK=D` (hoặc E/F/G) → `runs/cycles/<track>-<ts>/cycle.json`, verdict
  `fixed_verified` = tấn công thành công ở bản lỗi và bị chặn sau khi đổi parameter.
- Đưa bằng chứng vào báo cáo/DApp: `uv run python -m lab.reporting.thesis`, `make dashboard`.
- In một vòng lặp: `make report RUN_ID=<tên thư mục trong runs/cycles/>` (manifest + `cycle.json` trước/sau).
- Đã kiểm chứng 2026-12-08: Python 357 · forge 48 · backend 97 · DApp 96 · `test-slow` 5, cả 4 track `fixed_verified`.
  Chỉ còn `make lab-up` chưa chạy (cần docker).

## Files
- `report.md` — khung luận văn (10 chương) + bảng số thật (sinh, không sửa tay).
- `responsible-use.md` — phạm vi sử dụng có trách nhiệm (chỉ lab cục bộ, không hệ thống thật).
- `figures/` — chart sinh từ artifact.
- `portfolio.md` — tổng hợp run/CVE/corpus.
- `slides-outline.md` — outline slide (tác giả dựng slide thật).
- `demo-script.md` — kịch bản demo chạy thật (các lệnh có thật trong repo).
- `security-architecture.md` — bài Lựa chọn 2 (kiến trúc, thành phần bảo mật, rủi ro & giảm thiểu);
  bản gộp `.docx`/`.pdf` được sinh từ file này, không lưu trong repo.
- Kịch bản demo theo profile (6 profile, control tắt, bằng chứng, giới hạn) ở `docs/demo/demo-15-20.md`.

## Hạ tầng bàn giao
- Compose profiles: `deploy/compose/profiles.yml` (sáu profile: standard, fixed, D_missing_validation, E_nonce_bias, F_vulnerable_build, G_weak_policy).
- CI: `.github/workflows/ci.yml` (chạy `make test`).
- Backup/restore: `scripts/ops/backup.sh`, `restore.sh`; clean-rebuild: `scripts/ops/clean-rebuild.sh`.
- Gate tổng: `docs/experiments/acceptance.md` (mục Q6).
