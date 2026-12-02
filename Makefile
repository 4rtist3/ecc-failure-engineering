.PHONY: doctor test test-ts test-py test-sol test-slow chain-up chain-down chain-reset test-chain

doctor:
	@bash scripts/doctor/doctor.sh

test: test-ts test-py test-sol

test-ts:
	pnpm -r --if-present test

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
