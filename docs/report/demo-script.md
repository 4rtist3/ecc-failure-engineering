# Kịch bản demo (chạy thật)

Mọi lệnh dưới đây có thật trong repo. **Video demo do tác giả ghi** từ kịch bản này.

## 0. Toàn bộ test xanh
```bash
make test
```

## 1. Lab ECC theo mốc
```bash
make test-m5
make test-m6
make test-m7
make test-m8
make test-m9
```

## 2. Baseline ECDLP (track A) — một run thật
```bash
uv run python -m lab.cli run --track A --curve toy24 --solver rho --seed 7 --budget 30
```

## 3. Sáu CVE historical — sinh lại dossier + registry (build thật)
```bash
uv run python -m lab.cve.run_h --live --out data/public-corpus
```
Kết quả: 7 CVE = 2 reproduced (Bouncy Castle, node-forge), 3 partially_reproduced (go-jose, PuTTY P-521, pyca),
2 literature_only (OpenSSL CVE-2024-13176, OpenPGP.js CVE-2019-9155). Xem `data/public-corpus/D7/summary.json`.

## 4. So sánh vulnerable/fixed
```bash
uv run python -m lab.reporting.before_after
```

## 5. Báo cáo tái lập + khung luận văn
```bash
uv run python -m lab.reporting.portfolio
uv run python -m lab.reporting.thesis
```

## 6. Dashboard chỉ đọc (hiện cả run failed/timed_out)
```bash
uv run python -m lab.reporting.dashboard
```
Mở `runtime/dashboard/index.html`.

## 7. Backup/restore + clean-rebuild (bàn giao)
```bash
uv run python -m lab.ops.backup
```
Scripts: `scripts/ops/backup.sh`, `scripts/ops/restore.sh`, `scripts/ops/clean-rebuild.sh`.
