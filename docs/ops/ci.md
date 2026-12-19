# CI — job nào chạy gì, và những gì CI **không** chạy

Tài liệu này mô tả `.github/workflows/ci.yml` (mục M8 của `docs/report/independent-review.md`): mỗi job kiểm
cái gì, vì sao, và ranh giới trung thực của nó. Số liệu trong báo cáo **không** đến từ CI trừ khi nói rõ.

## Bốn job

| Job | Runner | Kiểm cái gì |
|---|---|---|
| `containers` | ubuntu-latest | Bản sao của `make test` (pytest nhanh + slow, `forge test`, DApp/backend vitest + typecheck) nhưng **bind-mount từng thư mục** thay vì cả repo |
| `lab` | ubuntu-latest | Toolchain trên host: `make db-up`, `make test-host`, `make test-backend` (anvil + Postgres thật), `make test-chain`, rồi `pytest -m slow lab/tests tests/integration` |
| `compose-smoke` | ubuntu-latest | Dựng **stack compose thật**: `make lab-up PROFILE=standard` → healthcheck qua edge HTTPS → `make seed-demo` → `make smoke` → dọn dẹp |
| `ops` | ubuntu-latest | Kiểm tra tĩnh: compose parse cho 6 profile, chỉ `edge` publish cổng, mạng nội bộ, hardening từng service, hợp đồng `make lab-config` / `print-compose` |

`lab` chạy sau `containers` (`needs`); `compose-smoke` và `ops` chạy song song. Mọi job đều có `timeout-minutes`.

## `containers` — mount hẹp (M8c)

`make test` trong Makefile bind-mount **cả repo** vào container test, nên container đọc được `runtime/secrets/`,
`deploy/certs/`, `.env`. Trong CI, từng bộ test chỉ nhận đúng những đường dẫn nó cần, ở chế độ chỉ đọc:

| Container | Mount (read-only trừ khi ghi chú) | Vì sao |
|---|---|---|
| `ecclab/lab` (pytest) | `lab`, `tests`, `data`, `docs`, `scripts`, `apps`, `services`, `packages`, `ontology`, `contracts`, `.github`, `deployments`, `deploy/compose`, `deploy/profiles`, `deploy/nginx`, `deploy/postgres`, `evidence`, `Makefile`, `pyproject.toml`, `uv.lock`, `README.md`, `.gitignore` | `lab/tests` + `tests/integration` đọc corpus (`data/`), tài liệu (`docs/`), compose/profile/nginx/postgres (`deploy/`), mã nguồn backend/DApp/hợp đồng (test kiến trúc + control map), bộ bằng chứng đã commit (`evidence/` — `test_thesis.py`, `test_manifest.py`), `Makefile`, `.github/workflows/ci.yml`, `.gitignore` |
| `ecclab/foundry` (forge) | `contracts` (**rw**: forge ghi `out/`, `cache/`, `broadcast/`), `packages/crypto-vectors`, `deployments` (**rw**) | đúng hai `fs_permissions` trong `contracts/foundry.toml` (`../packages/crypto-vectors` đọc, `../deployments` đọc-ghi); bước chạy `make sol-libs` trước (submodule `forge-std`/`openzeppelin` phải có sẵn, container không fetch được) |
| `ecclab/backend:test` (TS) | `package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`, `tsconfig.base.json`, `packages`, `apps`, `services`, `db`, `deploy/docker`, `deploy/nginx`, `deploy/profiles` | `/src` được `deploy/docker/ts-tests.sh` đồng bộ vào `/app`; test đơn vị đọc `deploy/nginx/edge.conf` và `db/migrations` |

**Không mount** `runtime/`, `runs/`, `node_modules`, `.venv`, `deploy/certs`, `.env*`, `.git`. `runtime/` và `runs/`
trong container là thư mục rỗng, ghi được, lấy từ `$RUNNER_TEMP` — nên container test vừa không thấy secret, vừa
không ghi evidence vào checkout. Vì không có `.git`, `lab/common/environment.py` ghi `git_commit: "unknown"` trong
evidence của container; không test nào đòi commit thật. Bộ pytest (fast + slow) đã được chạy lại trên host lab ngày 19/12/2026 với đúng mount list này; số liệu hiện hành ở `docs/report/README.md`.

`make test` trên máy dev **không đổi** (Makefile không bị sửa ở đây); xem "Việc còn mở" bên dưới.

## `lab` — `tests/integration` không còn bị skip (M8a)

Bước cuối của job chạy `uv run pytest -q -rs -m slow lab/tests tests/integration` trên host, nơi có
`anvil`/`forge`/`cast`; fixture `lab_chain` tự dựng chain (`scripts/chain/reset.sh`) nếu chưa có chain nào chạy.

Ngay sau đó là một bước **chặn skip**: nếu log có `live lab chain unavailable` hoặc `deployments manifest missing`
(tức `tests/integration` tự bỏ qua vì thiếu chain/manifest) thì job **fail**. Trước thay đổi này, `tests/integration`
luôn bị skip trong CI và không ai biết.

Trong container `ecclab/lab`, `tests/integration` vẫn skip **có chủ đích** (image không có anvil/forge); đó là lý do
bước chặn skip nằm ở job `lab` chứ không phải `containers`.

## `compose-smoke` — stack thật (M8b)

1. `scripts/ops/gen-certs.sh` — cert tự ký chỉ dùng cho lab (`deploy/certs/` git-ignored; `edge.yml` mount nó, không bake).
2. `make image-lab image-foundry` — `chain`/`deployer` (`ecclab/foundry`) và `lab-runner`/`dashboard` (`ecclab/lab`)
   **không có** `build:` trong `deploy/compose/stack.yml`, nên thiếu image local thì compose sẽ cố kéo từ registry.
3. `make lab-up PROFILE=standard` (build `api`/`relayer`/`indexer`/`edge`, chờ healthcheck) → `curl -fsk https://127.0.0.1:8443/api/health/live`.
4. `make seed-demo` + `make smoke` — chain **trên host** (anvil + forge + cast), không đụng chain trong stack (stack không publish cổng RPC).
5. Dọn dẹp `if: always()`: `make lab-down PROFILE=standard` + `make chain-down`.

Không dùng secret nào của kho: cert edge là tự ký, `relayer.key` là **khóa dev công khai** của anvil.

## Những gì CI **không** chạy

- **Track F (đo timing OpenSSL thật, `make track-f-openssl`)**: cần image `ecclab/openssl` (hai bản OpenSSL 3.0.15 /
  3.0.16) và đo trên core đã pin. Runner GitHub là VM chia sẻ, không pin core được, và kiến trúc runner không phải
  x86_64 lab nên **CI không đo được**; bản ghi `docs/experiments/track-f.md` đến từ máy lab, không phải từ CI.
  Nếu sau này dùng self-hosted runner aarch64 thì càng không so sánh được với số đo x86_64.
- **`make cycle`, `make run-track`, `make report`, `make dashboard`**: sinh evidence thật + bundle dashboard; chưa có trong CI.
- **`make lab-switch`** (`scripts/ops/lab-switch.sh`): export evidence + dump DB + `reset-demo` + dựng profile mới; chưa có
  trong CI (nó phá huỷ dữ liệu demo của profile đang chạy, nên để người vận hành chạy tay).
- **`make test-backend-smoke`** (`scripts/backend/smoke.sh`) và **`make test-dapp-e2e`** (`scripts/e2e/dapp.sh`): chưa có trong CI.
- **Năm profile còn lại** (`fixed`, `D_missing_validation`, `E_nonce_bias`, `F_vulnerable_build`, `G_weak_policy`): chỉ được
  parse compose ở job `ops`; CI chỉ dựng stack thật cho `standard`.
- **`make test` nguyên bản**: CI không còn gọi `make test` (vì nó mount cả repo); CI chạy bản mount hẹp tương đương.
- **Image pin theo digest**: CI build image từ source trong checkout, không pin digest.

## Đọc log khi đỏ

Mỗi bước `run` ghi log ra `/tmp/*.log`; bước `if: failure()` gọi `python3 -m lab.ops.ci_failures <log>` để in
annotation `::error::` và ghi tóm tắt vào job summary (kho công khai: log thô cần quyền admin).

## Việc còn mở (đề xuất, chưa sửa ở đây)

- Makefile `test-py-c` / `test-sol-c` / `test-ts-c` vẫn mount `$(CURDIR)`; nên thu hẹp như bảng trên để `make test`
  trên máy dev cũng không lộ `runtime/secrets` cho container test.
- `lab/tests/test_ops_config.py::test_ci_runs_make_test` hiện khớp chuỗi `make test` trong **chú thích** của bước
  pytest (CI không còn gọi `make test`). Nên đổi guard thành: CI không mount `runtime/` và có bước chạy
  `tests/integration`.
