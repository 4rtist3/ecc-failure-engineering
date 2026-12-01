.PHONY: doctor test test-ts test-py test-sol test-slow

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
