# Revised-alignment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Trạng thái 2026-12-16 — tick theo bằng chứng, không theo lời khai.** Mỗi Task có commit tương ứng trên
> `revised-alignment` (Task 1 `07edf25` … Task 17 `228d782`) và được audit độc lập kiểm chứng trên hệ thống thật:
> `make test` trong container (pytest 419 + slow 6, forge 48, DApp 139, backend unit), `make test-backend` 169
> trên anvil + Postgres, `lab-up`/`lab-switch` (28 s), JWT qua edge 15/15, `cycle` D/E/F/G `fixed_verified`.
> Dấu tick nghĩa là *deliverable của bước đó có mặt và chạy được*; nó không khẳng định thứ tự viết test hay code.
> Sau audit (cùng ngày): mạng `front`/`lab` → internal (`edge` chỉ chứa edge), edge bind loopback, compose qua env-file khi
> `sudo docker`, nhãn `curve`/`build` của run manifest ghi đúng thứ đã tấn công, `make track-f-openssl` ghi
> record OpenSSL vào D6 (Task 14 trước đó chỉ có văn xuôi).

**Goal:** Đưa đồ án thành một hệ thống chạy thật trên Docker, 5 kịch bản lỗi chuyển tuần tự, bám đủ hai file spec.

**Architecture:** Một bộ service duy nhất (edge, api, relayer, indexer, chain, db, lab-runner, dashboard, telemetry) tham số hóa theo `SWAP_PROFILE`; mỗi profile tắt đúng một control. Ba ngữ cảnh ECC: ví secp256k1 (EIP-712), kênh JWE ECDH P-256, API token JWT ES256. Mọi toolchain nằm trong image.

**Tech Stack:** Python 3.12 + uv + fpylll, Node 22 + TypeScript (`jose` cho JWT), Foundry, Docker Compose, Postgres 16, nginx.

**Spec:** `docs/superpowers/specs/2026-12-15-revised-alignment-design.md`

## Global Constraints

- Mọi lệnh test/chạy thực hiện trong container; host không cài Python/Node/forge/gcc.
- Image build cho cả `linux/arm64` và `linux/amd64`.
- Control ID đúng Proposal §7.8: `SEC-L01` nonce/domain Router (không tắt), `SEC-C01` TLS+point validation, `SEC-S01` secret+DB, `SEC-E01` manifest+hash+tách ground truth. ID mới: `SEC-N01` nonce signer, `SEC-F01` constant-time, `SEC-V01` chính sách verifier (lệnh + JWT).
- Tên lệnh Makefile giữ đúng §7.11: `lab-up`, `seed-demo`, `smoke`, `run-track`, `report`, `reset-demo`; thêm `lab-switch`, `cycle`, `lab-down`.
- 5 kịch bản = profile `standard`/`fixed` (không lỗi) + `D_missing_validation` (SEC-C01) + `E_nonce_bias` (SEC-N01) + `F_vulnerable_build` (SEC-F01) + `G_weak_policy` (SEC-V01). Không `vulnerable`. Mỗi profile tắt đúng một control.
- Không có công tắc lỗi trên DApp; chỉ operator đổi profile lúc dựng, không bật/tắt nóng, không chạy song song hai profile.
- Solver không bao giờ đọc ground truth. Không khai "đã chạy" cho phần chưa chạy thật.
- Không commit/push khi tác giả chưa yêu cầu.

## Review Focus

- **Profile file khai gian** (tắt control nhưng không liệt kê, hoặc ngược) → `parseProfile`/`parse_profile` phải từ chối; pinned trong Task 1.
- **JWT `alg:none` hoặc đổi `alg` sang HS256 với khóa công khai** → verifier strict phải từ chối; pinned trong Task 5.
- **JWT của ví A dùng để đọc lịch sử ví B** (`sub` ≠ `:address`) → 403; pinned trong Task 5.
- **lab-switch giữa hai profile mà chain/DB state rò sang nhau** → schema + volume tách theo profile; pinned trong Task 4.
- **Run manifest thiếu image digest** khi chạy trong container → manifest ghi digest mọi service; pinned trong Task 8.

---

## Task 1: Đổi control ID + tách 5 profile (nền cho mọi task)

**Files:**
- Modify: `lab/common/faults.py`, `services/backend/src/faults.ts`
- Delete: `deploy/profiles/vulnerable.yaml`
- Create: `deploy/profiles/{D_missing_validation,E_nonce_bias,F_vulnerable_build,G_weak_policy}.yaml`
- Modify: `lab/cycle.py`, `lab/run_track.py`, Makefile, `scripts/ops/seed-secrets.sh`
- Test: `lab/tests/test_faults.py`, `services/backend/test/unit/faults.test.ts`

**Interfaces:**
- Produces (Python): `PROFILES = ("standard","fixed","D_missing_validation","E_nonce_bias","F_vulnerable_build","G_weak_policy")`; `FaultParams.weak()` maps `receiver.validate_point=False→SEC-C01`, `signer.nonce!="deterministic"→SEC-N01`, verifier policy off `→SEC-V01`, `timing.build!="fixed"→SEC-F01`.
- Produces (TS): same `Profile` union and `controlsOff` mapping.
- Each `<profile>.yaml` has exactly one control in `disabled_controls`; `standard`/`fixed` have `[]`.
- `PROFILE_TRACK = {"D":"D_missing_validation","E":"E_nonce_bias","F":"F_vulnerable_build","G":"G_weak_policy"}` added to `lab/cycle.py`.

- [x] **Step 1: Failing test** — in `test_faults.py`: `test_each_fault_profile_disables_exactly_one_control` (loop 4 profiles, assert `len(weak)==1` and equals the expected ID), `test_control_ids_match_proposal` (assert `SEC-N01`/`SEC-V01`/`SEC-F01` present, `SEC-E01` not produced by nonce), `test_no_vulnerable_profile` (`"vulnerable" not in PROFILES`). TS mirror in `faults.test.ts`.
- [x] **Step 2: Run, verify fail** — `docker run --rm ecclab/lab pytest lab/tests/test_faults.py -q`; expect FAIL (profiles missing).
- [x] **Step 3: Implement** — rename control IDs in `weak()`/`controlsOff`; extend `PROFILES`/`Profile`; write 4 YAML files (copy `standard.yaml`, flip one value, set its one control). Update `cycle.py` to attack `PROFILE_TRACK[track]` before `fixed`; update `run_track.py` controlId recording; update Makefile `PROFILE ?=` validation and `seed-secrets.sh` to accept the new names.
- [x] **Step 4: Run, verify pass** — pytest + `pnpm --filter @ecclab/backend test -- faults`.
- [x] **Step 5: Update every reference** — grep the repo for `"vulnerable"` and `SEC-E01`/`SEC-L01` string literals outside Router low-s; fix dashboard/UI/cve/report/charts call sites so their tests pass again. Run `make test` (container) green.
- [x] **Step 6: Commit** — `refactor(lab): split per-track fault profiles + control IDs per Proposal §7.8`.

## Task 2: Image build + một lệnh test trong container

**Files:**
- Create: `deploy/docker/lab.Dockerfile`, `deploy/docker/foundry.Dockerfile`, `deploy/docker/edge.Dockerfile`
- Modify: `services/backend/Dockerfile` (multi-stage, non-root, test stage)
- Create: `docker-compose.test.yml`, `.dockerignore` (hoặc sửa)
- Modify: Makefile (`images`, `test`), `.github/workflows/ci.yml`

**Interfaces:**
- Produces: images `ecclab/lab`, `ecclab/foundry`, `ecclab/backend`, `ecclab/edge`.
- `make images` builds all; `make test` runs pytest (gồm slow), forge, vitest backend+DApp, test tích hợp trong container.

- [x] **Step 1: Failing test** — `make test` hiện chạy trên host và sẽ fail/không có image; đặt mục tiêu: `docker run --rm ecclab/lab pytest -q` chạy được. Thêm `lab/tests/test_repo_roots.py`-style guard không cần; dùng chính `make test` làm tiêu chí.
- [x] **Step 2: Verify fail** — `make images` chưa có → fail.
- [x] **Step 3: Implement** — `lab.Dockerfile`: python:3.12-slim + build-essential + uv + `uv sync` + fpylll; `foundry.Dockerfile`: `FROM ghcr.io/foundry-rs/foundry` + copy contracts + `forge build`; `edge.Dockerfile`: build DApp (`node → pnpm --filter @ecclab/dapp build`) rồi `nginx:alpine` phục vụ `dist` + proxy `/api`; backend Dockerfile multi-stage với `USER node`. `.dockerignore` loại `node_modules`, `runtime/`, `runs/`, `deploy/certs/`, `.env*`, `.git`.
- [x] **Step 4: Verify pass** — `make images && make test` xanh (pytest, forge, vitest, integration).
- [x] **Step 5: Commit** — `build(docker): toolchain images + one in-container make test`.

## Task 3: Compose một bộ service, 5 vùng, secret theo service

**Files:**
- Rewrite: `deploy/compose/profiles.yml` → `deploy/compose/stack.yml` (một bộ service tham số hóa)
- Modify: `deploy/compose/db.yml`, `deploy/compose/edge.yml`, `deploy/nginx/edge.conf`
- Create: compose services `chain`, `deployer`, `lab-runner`, `dashboard`
- Modify: `scripts/ops/seed-secrets.sh` (tách `receiver/`, `jwt/`, `relayer.key`), Makefile `COMPOSE`
- Test: `lab/tests/test_ops_config.py`

**Interfaces:**
- Produces: `COMPOSE_PROJECT_NAME=ecclab-$(PROFILE)`; networks `edge, front, app, rpc, lab` tên theo project; chỉ edge publish `8443`; `db` không `ports:`; api mount `receiver/`+`jwt/`, relayer mount chỉ `relayer.key`.

- [x] **Step 1: Failing test** — `test_ops_config.py`: `test_only_edge_publishes_ports`, `test_db_not_published`, `test_edge_not_on_app_network` (edge chỉ `edge`+`front`), `test_api_and_relayer_have_disjoint_secret_mounts`, `test_networks_are_project_scoped` (không có `name: ecclab-app` cứng), `test_chain_and_lab_runner_services_exist`.
- [x] **Step 2: Verify fail** — pytest → fail (profiles.yml cũ).
- [x] **Step 3: Implement** — gộp 3 bản sao thành một bộ dùng `SWAP_PROFILE`; mạng front cho edge↔api; thêm anvil service `chain` (image foundry, bind bridge, không publish), `deployer` one-shot (forge script deploy+seed → volume `deployments`), `lab-runner` (image lab), `dashboard` (image lab, đọc evidence volume, phục vụ chỉ đọc). nginx thêm `limit_req_zone`. `seed-secrets.sh` tạo thư mục con theo service.
- [x] **Step 4: Verify pass** — pytest; `docker compose -p ecclab-standard -f … config -q` OK (chạy trong container có docker CLI, hoặc host sau khi `newgrp docker`).
- [x] **Step 5: Commit** — `refactor(compose): single parameterized stack, 5 zones, per-service secrets`.

## Task 4: `make lab-switch` + cycle theo profile mới

**Files:**
- Create: `scripts/ops/lab-switch.sh`
- Modify: Makefile (`lab-switch`, `lab-up`, `reset-demo`), `lab/cycle.py`
- Test: `lab/tests/test_ops_config.py` (lệnh tồn tại, đúng chuỗi bước), `lab/tests/test_run_track.py` (cycle dùng profile đúng)

**Interfaces:**
- Consumes: Task 1 `PROFILE_TRACK`, Task 3 COMPOSE.
- Produces: `make lab-switch PROFILE=<p>` = export evidence cũ → `lab-down` → reset chain snapshot + schema/secret/corpus riêng → `lab-up` → healthcheck → in `profile=… · control tắt: …`.

- [x] **Step 1: Failing test** — `test_lab_switch_target_runs_full_sequence` (grep script: export, down, reset, up, healthcheck theo thứ tự), `test_cycle_attacks_track_profile` (cycle D tấn công `D_missing_validation` rồi `fixed`).
- [x] **Step 2: Verify fail.**
- [x] **Step 3: Implement** — script + cập nhật `cycle.py` (`run_track(PROFILE_TRACK[track], …)` thay `"vulnerable"`; `parameter_changed` ghi đúng tên file).
- [x] **Step 4: Verify pass** — pytest.
- [x] **Step 5: Commit** — `feat(ops): make lab-switch sequential profile switch (P§7.4/7.10)`.

## Task 5: JWT ES256 trong backend

**Files:**
- Create: `services/backend/src/auth/challenge.ts`, `src/auth/token.ts`, `src/auth/verify.ts`, `src/keys/jwtKeys.ts`, `src/api/routes/auth.ts`
- Modify: `src/api/routes/history.ts` (yêu cầu JWT), `src/api/app.ts` (mount `/auth`), `src/faults.ts` (verifier JWT policy)
- Test: `services/backend/test/unit/auth.test.ts`

**Interfaces:**
- Produces: `POST /auth/challenge {address}→{nonce,exp}`; `POST /auth/token {address,signature}→{token}` (JWT ES256, `kid,iss,aud,sub,exp`); `requireJwt(req)` middleware; `GET /wallets/:address/orders` cần JWT `sub==:address`.
- Verifier strict pin: `alg=ES256`, `kid` allowlist, curve P-256, `iss/aud/exp`. Profile `G_weak_policy` nới (builder chọn lớp lỗi Revised §9) qua cờ từ faults.

- [x] **Step 1: Failing test** — `auth.test.ts`: `issues_es256_token_for_valid_wallet_signature`, `rejects_alg_none`, `rejects_alg_confusion_hs256`, `rejects_expired`, `rejects_wrong_kid`, `history_requires_jwt_sub_matches_address` (ví A không đọc được lịch sử ví B → 403), `weak_policy_accepts_non_canonical_when_SEC_V01_off`.
- [x] **Step 2: Verify fail.**
- [x] **Step 3: Implement** — dùng `jose` (thêm vào `services/backend/package.json`); khóa ký JWT sinh vào `jwt/` của secret mount (Task 3); challenge nonce lưu DB với hạn ngắn, dùng một lần.
- [x] **Step 4: Verify pass** — `pnpm --filter @ecclab/backend test -- auth`.
- [x] **Step 5: Commit** — `feat(backend): JWT ES256 login + authenticated order history`.

## Task 6: DApp đăng nhập JWT

**Files:**
- Create: `apps/dapp/src/auth/useSession.ts`, `apps/dapp/src/auth/LoginButton.tsx`
- Modify: `apps/dapp/src/lib/api.ts` (gửi Bearer), history view
- Test: `apps/dapp/src/auth/useSession.test.ts`

**Interfaces:**
- Consumes: Task 5 endpoints. Produces: token trong bộ nhớ phiên, gửi kèm khi gọi history.

- [x] **Step 1: Failing test** — `signs_challenge_and_stores_token`, `history_call_sends_bearer`, `no_token_before_login`.
- [x] **Step 2–4:** fail → implement (ký EIP-191 bằng ví, dev wallet dùng anvil #1) → pass (`pnpm --filter @ecclab/dapp test` + typecheck).
- [x] **Step 5: Commit** — `feat(dapp): wallet-signed JWT login for order history`.

## Task 7: SEC-V01 phủ cả verifier lệnh lẫn JWT + D5 ca JWT

**Files:**
- Modify: `services/backend/src/orders/validate.ts`, `src/faults.ts` (một cờ cho mỗi verifier, kiểm chéo chung SEC-V01)
- Modify: `lab/track_g/adapters/__init__.py` (thêm adapter jwt-es256), `data/public-corpus/D5/verification.json` (ca `scheme=jwt-es256`, trường `library`/`version`)
- Test: `lab/tests/test_track_g_adapters.py`, `services/backend/test/unit/faults.test.ts`

**Interfaces:**
- Produces: `G_weak_policy` tắt đúng `SEC-V01` (gồm low-s lệnh + policy JWT); D5 có hàng JWT với `expected`/`actual` theo adapter.

- [x] **Step 1: Failing test** — `test_sec_v01_covers_order_and_jwt`, `test_d5_has_jwt_es256_cases`, `test_d5_rows_carry_library_version`.
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `feat(track-g): unify verifier policy control + JWT differential cases`.

## Task 8: Telemetry + image digest trong run manifest

**Files:**
- Create: `services/backend/src/telemetry.ts` (log có cấu trúc, lọc secret), compose service `telemetry` (Task 3)
- Modify: `lab/run_track.py` / `lab/common/manifest.py` (ghi `services[].image_digest`)
- Test: `lab/tests/test_manifest.py`, `services/backend/test/unit/telemetry.test.ts`

**Interfaces:**
- Produces: manifest field `images: {service: digest}`; telemetry ghi `request_id, order_hash, tx_hash, test_result`, không ghi secret.

- [x] **Step 1: Failing test** — `test_manifest_records_image_digests`, `telemetry_redacts_secret_fields`, `telemetry_records_ids`.
- [x] **Step 2–4:** fail → implement (digest lấy từ `DOCKER_IMAGE_DIGEST_*` env do compose truyền vào) → pass.
- [x] **Step 5: Commit** — `feat(evidence): telemetry stream + image digests in run manifest`.

## Task 9: Sửa lỗi kiến trúc backend

**Files:**
- Modify: `src/api/app.ts` (`trustProxy` một hop), `deploy/nginx/edge.conf` (`limit_req`), `src/api/routes/orders.ts` (mã lỗi thống nhất sau parse), `src/relayer/reconcile.ts` (xử lý `received` quá hạn)
- Test: `services/backend/test/unit/{limits,orders,reconcile}.test.ts`

**Interfaces:**
- Produces: mọi lỗi sau khi parse envelope trả cùng một mã/status; rate limit theo IP thật; lệnh `received` quá N giây được re-check.

- [x] **Step 1: Failing test** — `rate_limit_uses_client_ip_not_proxy`, `post_parse_failures_return_uniform_code`, `reconcile_revisits_stuck_received`.
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `fix(backend): real-ip rate limit, uniform post-parse errors, reconcile stuck orders`.

## Task 10: Corpus D1 / D3 / D7 theo Revised

**Files:**
- Modify: `lab/corpus/d1_enrich.py` (+ca smooth-order/anomalous/singular/supersingular toy), `data/public-corpus/D1/curves.json`
- Modify: `lab/track_e/generator/*` + `data/public-corpus/D3/*` (bỏ seed sinh khóa khỏi artifact công khai)
- Modify: `lab/cve/dossier.py`, `lab/cve/catalog.py` (+`precondition,root_cause,impact`; +CVE-2019-9155)
- Test: `lab/tests/test_corpus_d1_d6.py`, `test_cve_dossier.py`

**Interfaces:**
- Produces: D1 có `category ∈ {toy,standard,smooth,anomalous,singular,supersingular}`; D7 mỗi dossier có 3 trường mới + dossier thứ 7.

- [x] **Step 1: Failing test** — `test_d1_has_unsafe_teaching_curves`, `test_d3_public_artifact_has_no_key_seed`, `test_d7_dossiers_have_precondition_root_cause_impact`, `test_cve_2019_9155_dossier_exists`.
- [x] **Step 2–4:** fail → implement (anomalous/supersingular dừng ở phân tích trên toy, Revised §5) → pass.
- [x] **Step 5: Commit** — `feat(corpus): unsafe-curve teaching cases, truth-isolated D3, 7th CVE + required D7 fields`.

## Task 11: Track E bản vá RFC 6979 thật + sửa lưới leak

**Files:**
- Modify: `lab/track_e/experiments/fixed/run_fixed.py` (RFC 6979 thật), `lab/common/ecdsa.py` (nếu cần hàm `rfc6979_k`)
- Modify: `lab/track_e/experiments/run_e.py` (GRID `msb_known/lsb_known` về mức rò ít bit có nghĩa)
- Test: `lab/tests/test_track_e_fixed.py`, `test_track_e_experiments.py`

**Interfaces:**
- Produces: `rfc6979_k(d, z, n, hashfunc)` khớp test vector RFC 6979 Appendix A.2.5 (NIST P-256); GRID leak bits hợp lý.

- [x] **Step 1: Failing test** — `test_rfc6979_k_matches_rfc_vectors` (so với giá trị `k` công bố cho P-256 "sample"), `test_grid_leak_bits_are_meaningful` (known_bits không ≥ bitlen−16).
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `fix(track-e): real RFC 6979 nonce in the patched signer; meaningful leak grid`.

## Task 12: Track E minh họa trên chain + xoay khóa re-test

**Files:**
- Modify: `tests/integration/lab-signer-swap/*` (ký lệnh mới bằng khóa khôi phục, gửi Router, kiểm số dư)
- Create: `lab/track_e/experiments/rotate_retest.py`
- Test: `tests/integration/lab-signer-swap/test_onchain_impact.py`

**Interfaces:**
- Produces: bằng chứng số dư đổi trong chain lab; `rotate_retest` xoay khóa lab + thu hồi allowance cũ, lệnh ký bằng khóa cũ bị từ chối.

- [x] **Step 1: Failing test** — `test_recovered_key_signs_order_balance_changes` (slow, cần chain), `test_rotated_key_revokes_old_allowance`.
- [x] **Step 2–4:** fail → implement → pass (`make test` trong container có anvil).
- [x] **Step 5: Commit** — `feat(track-e): on-chain impact + key-rotation re-test (P§7.5/7.10)`.

## Task 13: Bản quét D/E + đồ thị + cross-check solver

**Files:**
- Modify: `lab/track_d/experiments/run_d.py` (quét Q), `lab/track_e/experiments/run_e.py` (quét N quanh 60 trên P-521)
- Modify: `lab/reporting/charts.py` (`track-e-success-vs-n.png`, `track-d-success-vs-q.png`)
- Create: `lab/track_e/crosscheck.py` (bdd-predicate / BreakingECDSAwithLLL trên dữ liệu tổng hợp)
- Test: `lab/tests/test_track_d_experiments.py`, `test_track_e_experiments.py`, `test_charts.py`

**Interfaces:**
- Produces: sweep rows `{N, trials, recovered, rate, ci_low, ci_high}`; hai PNG; `crosscheck` trả khớp/không (hoặc `unavailable` nếu không cài được → REQ `partial`).

- [x] **Step 1: Failing test** — `test_e_sweep_covers_N_around_60_p521`, `test_d_sweep_varies_query_budget`, `test_success_vs_n_chart_written`, `test_crosscheck_agrees_or_marks_unavailable`.
- [x] **Step 2–4:** fail → implement (P-521 sweep đánh `slow`) → pass.
- [x] **Step 5: Commit** — `feat(track-d,e): success-vs-Q and success-vs-N sweeps with CI + charts + solver cross-check`.

## Task 14: Track F adapter OpenSSL bản lỗi/đã vá

**Files:**
- Create: `deploy/docker/openssl.Dockerfile` (build OpenSSL 3.x lỗi + bản vá CVE-2024-13176)
- Create: `lab/track_f/openssl_adapter.py`
- Modify: `lab/track_f/collector.py`, `docs/experiments/track-f.md`
- Test: `lab/tests/test_track_f_collector.py`

**Interfaces:**
- Produces: adapter đo ECDSA sign trên hai build; nhãn `host_suitable_for_cve_timing`, bộ đếm ARM, ghi rõ không phải RDTSC.

- [x] **Step 1: Failing test** — `test_openssl_adapter_measures_both_builds`, `test_label_marks_arm_counter_not_rdtsc`.
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `feat(track-f): OpenSSL vuln/patched timing adapter (detection level, ARM counter labelled)`.

## Task 15: Track G differential đủ 4 thư viện + D2 cpu_cycles

**Files:**
- Modify: `lab/track_g/adapters/__init__.py` (+OpenSSL, +Bouncy Castle qua image), `data/public-corpus/D5/verification.json`
- Modify: `lab/corpus/d2_benchmark.py` (đo `cpu_cycles` bằng bộ đếm phù hợp trong container)
- Test: `lab/tests/test_track_g_adapters.py`, `test_corpus_d1_d6.py`

**Interfaces:**
- Produces: ma trận D5 có 4 cột thư viện (N/A khi không hỗ trợ); D2 `cpu_cycles` khác null, kèm nhãn loại bộ đếm.

- [x] **Step 1: Failing test** — `test_differential_runs_four_libraries`, `test_d2_cpu_cycles_measured_or_labelled_null`.
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `feat(track-g): four-library differential; D2 cpu-cycle instrumentation`.

## Task 16: Mô hình + README + demo + sơ đồ

**Files:**
- Modify: `ontology/system.yaml` (+`SessionToken`, `Zone`, `Control`, chuỗi 9 bước), `lab/tests/test_ontology.py`
- Rewrite: `README.md` (sơ đồ 5 vùng, bảng Revised→repo, bảng track↔thành phần↔profile, lệnh demo)
- Modify: `lab/reporting/architecture.py` (sơ đồ kiến trúc mới), `docs/demo/demo-15-20.md` (profile mới + lab-switch + JWT)
- Test: `lab/tests/test_architecture_figures.py`, `test_demo_script.py`, `test_ontology.py`

- [x] **Step 1: Failing test** — `test_ontology_has_session_token_and_zones`, `test_demo_script_uses_lab_switch_profiles`, `test_architecture_figure_shows_five_zones`.
- [x] **Step 2–4:** fail → implement → pass.
- [x] **Step 5: Commit** — `docs: Revised model backbone, README architecture map, demo script`.

## Task 17: Dọn repo

**Files:**
- Delete: `docs/spec/Proposal_Master_Topic14_ECC.docx`, `docs/plans/`, `lab/spikes/`, `docs/report/security-architecture.{docx,pdf}`
- Create: `docs/experiments/acceptance.md` (gom `Q*.md`); Delete các `Q*.md` sau khi gom
- Modify: mọi tham chiếu tới file đã xóa
- Test: `lab/tests/test_repo_roots.py` hoặc một guard mới quét tham chiếu gãy

- [x] **Step 1: Failing test** — `test_no_dangling_doc_references` (grep repo không còn trỏ `docs/plans/`, `security-architecture.pdf`, `lab/spikes`).
- [x] **Step 2: Verify fail.**
- [x] **Step 3: Implement** — xác nhận `lab/spikes` không còn import (`grep -r "lab.spikes"`), xóa, gom Q*, sửa tham chiếu.
- [x] **Step 4: Verify pass** — guard xanh + `make test` xanh.
- [x] **Step 5: Commit** — `chore: remove duplicate/superseded files, consolidate acceptance gates`.

---

## Thứ tự & phụ thuộc
1 (nền) → 2 → 3 → 4 phải làm trước. 5–6–7 (JWT) nối tiếp. 8, 9 độc lập sau 3. 10–15 (corpus/track) phần lớn độc lập, chạy sau 1. 16–17 cuối. Mỗi task kết thúc bằng `make test` xanh trong container.
