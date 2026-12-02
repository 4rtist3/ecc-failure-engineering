.PHONY: doctor test test-ts test-py test-sol test-slow chain-up chain-down chain-reset test-chain db-up db-down test-backend test-backend-smoke test-m5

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
	uv run pytest -q -m slow

test-m5:
	uv run pytest -q lab/tests/test_invalid_curve.py lab/tests/test_baseline_b.py lab/tests/test_track_d_generator.py lab/tests/test_track_d_oracle.py lab/tests/test_oracle_runner.py lab/tests/test_track_d_solver.py lab/tests/test_track_d_experiments.py lab/tests/test_secp256k1.py lab/tests/test_track_g_mutations.py lab/tests/test_track_g_adapters.py lab/tests/test_track_g_experiments.py
	cd contracts && forge test --match-path 'test/trackg/*' -q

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
