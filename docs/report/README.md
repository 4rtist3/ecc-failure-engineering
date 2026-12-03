# docs/report — bàn giao (handoff)

Các deliverable M9. **Quan trọng — trung thực:** phần code sinh `report.md` là **khung + bảng số
thật** từ artifact (`runs/`, `data/public-corpus/`). **Văn xuôi 40–60 trang, slide thực và video
demo là của tác giả hoàn thiện** — marker `[Phần văn xuôi: tác giả hoàn thiện]` đánh dấu nơi viết.

## Sinh lại (từ artifact thật)
- Báo cáo portfolio: `uv run python -m lab.reporting.portfolio` → `docs/report/portfolio.md`
- Khung luận văn: `uv run python -m lab.reporting.thesis` → `docs/report/report.md`
- So sánh vulnerable/fixed: `uv run python -m lab.reporting.before_after`
- Dashboard chỉ đọc: `uv run python -m lab.reporting.dashboard` → `runtime/dashboard/index.html`

## Files
- `report.md` — khung luận văn (10 chương) + bảng số thật (sinh, không sửa tay).
- `portfolio.md` — tổng hợp run/CVE/corpus.
- `slides-outline.md` — outline slide (tác giả dựng slide thật).
- `demo-script.md` — kịch bản demo chạy thật (các lệnh có thật trong repo).

## Hạ tầng bàn giao
- Compose profiles: `deploy/compose/profiles.yml` (standard/vulnerable/fixed).
- CI: `.github/workflows/ci.yml` (chạy `make test`).
- Backup/restore: `scripts/ops/backup.sh`, `restore.sh`; clean-rebuild: `scripts/ops/clean-rebuild.sh`.
- Gate tổng: `docs/experiments/Q6-handoff.md`.
