# ADR 0001 — Monorepo

**Status:** Accepted (2026-12-01)

**Context:** Một người thực hiện; contract, backend, DApp và lab dùng chung schema và golden vector; cần một commit mô tả toàn bộ trạng thái để tái lập.

**Decision:** Một repo `ecc-failure-engineering` gồm pnpm workspace (`packages/*`, `apps/*`, `services/*`), Foundry project ở `contracts/`, Python package `lab` (uv, Python 3.12) ở gốc. `make test` chạy cả ba ngôn ngữ.

**Consequences:** Phiên bản dependency pin tại một nơi; CI một pipeline. Adapter historical cần toolchain cũ chạy trong container riêng dưới `lab/cve-adapters/`, không ép vào toolchain chính.
