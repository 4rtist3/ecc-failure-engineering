# ecc-failure-engineering

Topic 14 — ECC Cryptanalysis & Implementation Failure Engineering (NT2205).

Plans: docs/plans/

## Bàn giao (handoff — M9)

Đồ án môn mật mã học, chạy cục bộ. Toàn bộ test: `make test`. Theo mốc: `make test-m5 … test-m9`.

**Báo cáo & dashboard (sinh từ artifact thật, không số tay):**
- `uv run python -m lab.reporting.portfolio` → `docs/report/portfolio.md` (tổng hợp run/CVE/corpus)
- `uv run python -m lab.reporting.thesis` → `docs/report/report.md` (khung luận văn 40–60 trang; văn xuôi do tác giả hoàn thiện)
- `uv run python -m lab.reporting.before_after` (so sánh vulnerable/fixed từ dossier CVE)
- `uv run python -m lab.reporting.dashboard` → `runtime/dashboard/index.html` (chỉ đọc; hiện cả run failed/timed_out; chặn path traversal)

**CVE historical & corpus:** `uv run python -m lab.cve.run_h --live` → 6 dossier `data/public-corpus/D7/` + registry.

**Hạ tầng:** compose profiles `deploy/compose/profiles.yml` (standard/fixed + 4 profile lỗi theo track D/E/F/G — compose sẽ được viết lại ở Task 3; không có nút bật lỗi); CI `.github/workflows/ci.yml` (chạy `make test`); backup/restore `scripts/ops/backup.sh|restore.sh`; clean-rebuild `scripts/ops/clean-rebuild.sh`.

**Gate:** `docs/experiments/Q0..Q6-*.md`. Slide/demo: `docs/report/slides-outline.md`, `docs/report/demo-script.md` (lệnh thật; slide/video do tác giả hoàn thiện).
