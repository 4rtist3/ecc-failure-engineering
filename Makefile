.PHONY: doctor test-ts test-py test-sol test-slow test-m5 test-m6 test-dapp test-m7 test-m8 test-m9 test-eplus test-dapp-e2e chain-down chain-reset test-chain db-up db-down test-backend test-backend-smoke chain-up seed-secrets lab-config lab-down lab-logs seed-demo smoke cycle run-track report reset-demo dashboard

doctor:
	@bash scripts/doctor/doctor.sh

test: test-ts test-py test-sol

# `test` không cần hạ tầng (không anvil/Postgres). Backend cần chain + DB nên nằm ở test-backend;
# `test-all` là hợp đồng CI: cả bốn lớp, không lớp nào bị bỏ qua.
test-all: test test-backend

test-ts:
	pnpm -r --filter '!@ecclab/backend' --if-present test

test-py:
	uv run pytest -q

test-sol:
	cd contracts && forge test -q

test-slow:
	uv run pytest -q -m slow lab/tests tests/integration

test-m5:
	uv run pytest -q lab/tests/test_invalid_curve.py lab/tests/test_baseline_b.py lab/tests/test_track_d_generator.py lab/tests/test_track_d_oracle.py lab/tests/test_oracle_runner.py lab/tests/test_track_d_solver.py lab/tests/test_track_d_experiments.py lab/tests/test_secp256k1.py lab/tests/test_track_g_mutations.py lab/tests/test_track_g_adapters.py lab/tests/test_track_g_experiments.py
	cd contracts && forge test --match-path 'test/trackg/*' -q

test-m6:
	uv run pytest -q lab/tests/test_hnp_core.py lab/tests/test_stats.py lab/tests/test_baseline_c.py lab/tests/test_track_e_generator.py lab/tests/test_track_e_solver.py lab/tests/test_track_e_evaluator.py lab/tests/test_track_e_experiments.py lab/tests/test_track_e_fixed.py

test-dapp:
	pnpm --filter @ecclab/dapp test
	pnpm --filter @ecclab/dapp typecheck

test-m4: test-dapp

test-m7:
	uv run pytest -q lab/tests/test_track_f_env.py lab/tests/test_track_f_collector.py lab/tests/test_track_f_controls.py lab/tests/test_track_f_collect_run.py lab/tests/test_stats_f.py lab/tests/test_track_f_analysis.py lab/tests/test_track_f_translator.py lab/tests/test_track_f_fixed.py

test-m8:
	uv run pytest -q lab/tests/test_corpus_registry.py lab/tests/test_cve_dossier.py lab/tests/test_cve_repro_logic.py lab/tests/test_cve_run_h.py

test-m9:
	uv run pytest -q lab/tests/test_portfolio.py lab/tests/test_dashboard.py lab/tests/test_ops_config.py lab/tests/test_backup.py lab/tests/test_before_after.py lab/tests/test_thesis.py lab/tests/test_demo_script.py

test-eplus:
	uv run pytest -q lab/tests/test_lattice.py lab/tests/test_leak_models.py lab/tests/test_linear_nonce.py lab/tests/test_eplus_integration.py

test-dapp-e2e:
	@bash scripts/e2e/dapp.sh

chain-down:
	@bash scripts/chain/down.sh

chain-reset:
	@bash scripts/chain/reset.sh

test-chain:
	@bash scripts/chain/smoke.sh

db-up:
	docker compose -p ecclab -f deploy/compose/db.yml up -d --wait

db-down:
	docker compose -p ecclab -f deploy/compose/db.yml down

test-backend:
	pnpm --filter @ecclab/backend test

test-backend-smoke:
	@bash scripts/backend/smoke.sh

# ---- Proposal 7.11 operator contract -----------------------------------------
# PROFILE = deployment profile (standard|vulnerable|fixed). TRACK = D|E|F|G. One fault per run.
# LAB_RPC_URL = what the compose backend uses to reach anvil. For `make lab-up` on one Linux host:
#   make chain-up ANVIL_HOST=bridge   (anvil binds the docker bridge gateway, not 0.0.0.0)
#   make lab-up PROFILE=standard      (api + relayer + indexer + db + HTTPS edge :8443)
PROFILE ?= standard
TRACK ?= D
RUN_ID ?=
export LAB_RPC_URL ?= http://host.docker.internal:8545
COMPOSE = docker compose -p ecclab-$(PROFILE) -f deploy/compose/db.yml -f deploy/compose/profiles.yml -f deploy/compose/edge.yml --profile $(PROFILE)

chain-up:
	@ANVIL_HOST=$(ANVIL_HOST) bash scripts/chain/up.sh

seed-secrets:
	@bash scripts/ops/seed-secrets.sh $(PROFILE)

lab-config:
	@$(COMPOSE) config -q && echo "compose config OK ($(PROFILE))"

lab-up: seed-secrets lab-config
	$(COMPOSE) up -d --build --wait
	@echo "profile=$(PROFILE) up. DApp+API: https://127.0.0.1:8443  (build the DApp with VITE_BACKEND_URL=/api)"

lab-down:
	$(COMPOSE) down

lab-logs:
	$(COMPOSE) logs -f

# Fresh chain: deploy + seed (Alice = anvil #1, relayer = anvil #2, pool 100k/200k).
seed-demo:
	@bash scripts/chain/reset.sh

smoke:
	@bash scripts/chain/smoke.sh

# Một lệnh cho vòng lặp đề bài: tấn công bản lỗi → đổi parameter → tấn công lại (phải thất bại).
# Tham số lỗi nằm ở deploy/profiles/<profile>.yaml; tấn công giữ nguyên ở cả hai lần.
cycle:
	uv run python -m lab.cycle --track $(TRACK)

run-track:
	uv run python -m lab.run_track --track $(TRACK) --profile $(PROFILE)

report:
	uv run python -m lab.cli report --run-id $(RUN_ID)

# Destructive: removes the lab DB volume and chain state. Export evidence first.
reset-demo:
	@bash scripts/chain/down.sh || true
	$(COMPOSE) down -v || true

# Dashboard read-only + bundle bằng chứng cho tab "Kết quả lab" của DApp (apps/dapp/public/lab/).
dashboard:
	uv run python -m lab.reporting.dashboard --bundle apps/dapp/public/lab
