.PHONY: doctor test test-ts test-py test-sol test-slow chain-up chain-down chain-reset test-chain db-up db-down test-backend test-backend-smoke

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
