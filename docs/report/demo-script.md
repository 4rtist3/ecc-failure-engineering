# Kịch bản demo (chạy thật)

Mọi lệnh dưới đây có thật trong repo. **Video demo do tác giả ghi** từ kịch bản này.

> **Quy ước chạy lab Python.** `fpylll`/`cysignals` cần toolchain C nên `uv run` trên host không phải lúc nào
> cũng dùng được. Các entry point có target `make` (`cycle`, `run-track`, `report`, `dashboard`) chạy trong image
> `ecclab/lab`; `HOST_PY=1 make …` chạy lại đúng lệnh đó bằng toolchain host. Entry point chưa có target thì chạy
> trực tiếp trong image:
> ```bash
> sudo docker run --rm --init --user "$(id -u):$(id -g)" -v "$PWD":/w -w /w ecclab/lab \
>     python -m lab.reporting.before_after
> ```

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

## 3. Bảy CVE historical — sinh lại dossier + registry (build thật)
```bash
uv run python -m lab.cve.run_h --live --out data/public-corpus
```
Kết quả: 7 CVE = 3 reproduced (Bouncy Castle, node-forge, pyca — witness bậc 2 trên SECT đo trên 45.0.0 và bị
46.0.5 từ chối), 3 partially_reproduced (go-jose, PuTTY P-521,
OpenPGP.js — bản dựng thật 4.2.0/4.3.0 + oracle residue, chưa khôi phục trọn khóa), 0 literature_only,
1 blocked (OpenSSL CVE-2024-13176 — đã đo detection-level
OpenSSL 3.0.15/3.0.16 trong D6, kết quả null, host aarch64 không đủ chuẩn ~300 ns, chưa trích khóa).
Xem `data/public-corpus/D7/summary.json`.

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
make dashboard          # → runtime/dashboard/index.html + bundle apps/dapp/public/lab/
```
Mở `runtime/dashboard/index.html`, hoặc xem tab **Kết quả lab** của DApp đang chạy
(`https://127.0.0.1:8443/lab/lab-runs.json` được `edge` phục vụ từ bundle vừa sinh).

## 7. Backup/restore + clean-rebuild (bàn giao)
```bash
uv run python -m lab.ops.backup
```
Scripts: `scripts/ops/backup.sh`, `scripts/ops/restore.sh`, `scripts/ops/clean-rebuild.sh`.

## 8. Stack sản phẩm chạy thật (compose, 9 container)
```bash
make lab-up PROFILE=standard     # chain + deployer + api + relayer + indexer + db + lab-runner + dashboard + edge
make verify-images               # digest image đang chạy == digest ghi trong runtime/image-pins.env
make seed-demo && make smoke     # chuỗi host (anvil 127.0.0.1:8545): deploy + seed + swap thật + chặn replay
```
Kiểm nhanh qua edge: `curl -sk https://127.0.0.1:8443/api/health/ready` → `{"ready":true,"problems":[]}`;
`curl -sk https://127.0.0.1:8443/api/config` trả manifest thật (router/pool/token). Chỉ `edge` publish cổng
(`127.0.0.1:8443`); `db`/`chain` không publish. E2E DApp trên stack thật: `tests/e2e/dapp-swap.ts` chạy trong
`ecclab/backend:test` với `BACKEND_URL=http://api:8080`, `RPC_URL=http://chain:8545` → `DAPP E2E OK`.
