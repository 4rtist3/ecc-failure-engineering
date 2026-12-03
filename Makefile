.PHONY: doctor test test-ts test-py test-sol test-slow chain-up chain-down chain-reset test-chain db-up db-down test-backend test-backend-smoke test-m5 test-m6 test-dapp test-dapp-e2e test-m4 test-m7 test-m8 test-m9 test-eplus

doctor:
	@bash scripts/doctor/doctor.sh

test: test-ts test-py test-sol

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

chain-up:
	@bash scripts/chain/up.sh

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
